'use strict';
// capx M5 native TLS plaintext agent. It captures application data *before* it
// is encrypted (and right after it is decrypted), so it works even against
// certificate pinning. It covers the common native TLS stacks:
//
//   - OpenSSL / BoringSSL : SSL_write / SSL_read (+ _ex variants)
//   - NSS (Firefox/Thunderbird) : PR_Write / PR_Read
//   - GnuTLS : gnutls_record_send / gnutls_record_recv
//   - Windows SChannel : EncryptMessage / DecryptMessage (secur32/sspicli)
//
// Each observation is shipped to the host via send({...}, arrayBuffer). When a
// socket fd is recoverable we also resolve the remote peer ip:port, which lets
// capx correlate the plaintext to the matching L3/L4 flow and HTTP transaction.
//
// Uses the Frida >= 17 module API (instance methods on Module objects); the
// older static Module.findExportByName(null, ...) was removed in Frida 17.

function resolveExport(name) {
  try {
    if (typeof Module.findGlobalExportByName === 'function') {
      var g = Module.findGlobalExportByName(name);
      if (g) return g;
    }
  } catch (e) {}
  try {
    if (typeof Module.findExportByName === 'function') { var legacy=Module.findExportByName(null,name);if(legacy)return legacy; }
  } catch(e) {}
  var modules = Process.enumerateModules();
  for (var i = 0; i < modules.length; i++) {
    try {
      var addr = modules[i].findExportByName(name);
      if (addr) return addr;
    } catch (e) {}
  }
  return null;
}

// peerFromFd best-effort resolves "ip:port" for a socket fd; "" when unknown.
function peerFromFd(fd) {
  if (fd === null || fd < 0) return '';
  try {
    var a = Socket.peerAddress(fd);
    if (a && a.ip !== undefined) return a.ip + ':' + a.port;
  } catch (e) {}
  return '';
}

// A stream is tied to the native TLS context, never inferred from a peer IP.
var streams = Object.create(null), streamSequence = 0;
function emit(fn, dir, buf, len, peer, key) {
  if (len <= 0 || buf.isNull() || !key) return;
  if (!streams[key]) streams[key] = { id: 'tls-' + (++streamSequence), send: 0, recv: 0 };
  var stream = streams[key], available = Math.min(len, 16 * 1024 * 1024);
  for (var offset = 0; offset < available; offset += 256 * 1024) {
    var size = Math.min(256 * 1024, available - offset);
    try {
      var data = buf.add(offset).readByteArray(size);
      send({ event: 'tls', func: fn, dir: dir, len: size, peer: peer || '', stream_id: stream.id, stream_offset: stream[dir] }, data);
    } catch (e) { stream[dir] += size; continue; }
    stream[dir] += size;
  }
  stream[dir] += len - available; // preserve a detectable gap rather than join lost bytes
}
function retireStream(name, prefix) {
  var address = resolveExport(name); if (!address) return;
  Interceptor.attach(address, { onEnter: function(args) { delete streams[prefix + args[0].toString()]; } });
}

var hooked = [];

// ---- OpenSSL / BoringSSL ----------------------------------------------------

// SSL_get_fd(ssl) -> int; lets us resolve the remote endpoint for correlation.
var sslGetFd = null;
(function () {
  var a = resolveExport('SSL_get_fd');
  if (a) {
    try { sslGetFd = new NativeFunction(a, 'int', ['pointer']); } catch (e) {}
  }
})();

function readSize(pointer) { return Process.pointerSize===8 ? pointer.readU64().toNumber() : pointer.readU32(); }

function sslPeer(ssl) {
  if (!sslGetFd || ssl.isNull()) return '';
  try { return peerFromFd(sslGetFd(ssl)); } catch (e) { return ''; }
}

function hookSSLWrite(name) {
  var addr = resolveExport(name);
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this.ssl = args[0];
      this.buf = args[1];
      this.num = args[2].toInt32();
    },
    onLeave: function (retval) {
      var n = retval.toInt32();
      if (n > 0) emit(name, 'send', this.buf, Math.min(n, this.num), sslPeer(this.ssl), 'ssl:' + this.ssl.toString());
    },
  });
  return true;
}

function hookSSLRead(name) {
  var addr = resolveExport(name);
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this.ssl = args[0];
      this.buf = args[1];
    },
    onLeave: function (retval) {
      var n = retval.toInt32();
      if (n > 0) emit(name, 'recv', this.buf, n, sslPeer(this.ssl), 'ssl:' + this.ssl.toString());
    },
  });
  return true;
}

function hookSSLWriteEx(name) {
  var addr = resolveExport(name);
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this.ssl = args[0];
      this.buf = args[1];
      this.num = args[2].toInt32();
      this.pw = args[3];
    },
    onLeave: function (retval) {
      if (retval.toInt32() !== 1 || this.pw.isNull()) return;
      var written = readSize(this.pw);
      if (written > 0) emit(name, 'send', this.buf, Math.min(written, this.num), sslPeer(this.ssl), 'ssl:' + this.ssl.toString());
    },
  });
  return true;
}

function hookSSLReadEx(name) {
  var addr = resolveExport(name);
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this.ssl = args[0];
      this.buf = args[1];
      this.pr = args[3];
    },
    onLeave: function (retval) {
      if (retval.toInt32() !== 1 || this.pr.isNull()) return;
      var got = readSize(this.pr);
      if (got > 0) emit(name, 'recv', this.buf, got, sslPeer(this.ssl), 'ssl:' + this.ssl.toString());
    },
  });
  return true;
}

// ---- NSS (Firefox) ----------------------------------------------------------
// PRInt32 PR_Write(PRFileDesc *fd, const void *buf, PRInt32 amount)
// PRInt32 PR_Read (PRFileDesc *fd, void *buf, PRInt32 amount)
function hookPRWrite(name) {
  var addr = resolveExport(name);
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function (args) { this.context = args[0]; this.buf = args[1]; this.num = args[2].toInt32(); },
    onLeave: function (retval) {
      var n = retval.toInt32();
      if (n > 0) emit(name, 'send', this.buf, Math.min(n, this.num), '', 'pr:' + this.context.toString());
    },
  });
  return true;
}

function hookPRRead(name) {
  var addr = resolveExport(name);
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function (args) { this.context = args[0]; this.buf = args[1]; },
    onLeave: function (retval) {
      var n = retval.toInt32();
      if (n > 0) emit(name, 'recv', this.buf, n, '', 'pr:' + this.context.toString());
    },
  });
  return true;
}

// ---- GnuTLS -----------------------------------------------------------------
// ssize_t gnutls_record_send(gnutls_session_t, const void *data, size_t size)
// ssize_t gnutls_record_recv(gnutls_session_t, void *data, size_t size)
function hookGnuSend(name) {
  var addr = resolveExport(name);
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function (args) { this.context = args[0]; this.buf = args[1]; this.num = args[2].toInt32(); },
    onLeave: function (retval) {
      var n = retval.toInt32();
      if (n > 0) emit(name, 'send', this.buf, Math.min(n, this.num), '', 'gnu:' + this.context.toString());
    },
  });
  return true;
}

function hookGnuRecv(name) {
  var addr = resolveExport(name);
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function (args) { this.context = args[0]; this.buf = args[1]; },
    onLeave: function (retval) {
      var n = retval.toInt32();
      if (n > 0) emit(name, 'recv', this.buf, n, '', 'gnu:' + this.context.toString());
    },
  });
  return true;
}

// ---- Windows SChannel -------------------------------------------------------
// EncryptMessage(ctx, fQOP, PSecBufferDesc pMessage, MessageSeqNo): plaintext is
// in the SECBUFFER_DATA buffer before the call. DecryptMessage(...): the
// SECBUFFER_DATA buffer holds the decrypted plaintext after the call.
var SECBUFFER_DATA = 1;
function eachDataBuffer(pMessage, fn) {
  if (pMessage.isNull()) return;
  var ps = Process.pointerSize;
  // SecBufferDesc { ULONG ulVersion; ULONG cBuffers; PSecBuffer pBuffers; }
  var cBuffers = pMessage.add(4).readU32();
  var pBuffers = pMessage.add(ps === 8 ? 8 : 8).readPointer();
  // SecBuffer { ULONG cbBuffer; ULONG BufferType; PVOID pvBuffer; } (16 bytes on x64)
  var stride = ps === 8 ? 16 : 12;
  for (var i = 0; i < cBuffers && i < 16; i++) {
    var b = pBuffers.add(i * stride);
    var cb = b.readU32();
    var type = b.add(4).readU32();
    var pv = b.add(8).readPointer();
    if (type === SECBUFFER_DATA && cb > 0 && !pv.isNull()) fn(pv, cb);
  }
}

function hookEncryptMessage(name) {
  var addr = resolveExport(name);
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function(args) {
      this.key = 'sspi:' + args[0].toString();
      this.plain = [];
      var chunks = this.plain;
      try { eachDataBuffer(args[2], function(pv, cb) { chunks.push({ bytes: pv.readByteArray(Math.min(cb,16*1024*1024)), length:cb }); }); } catch(e) { this.plain=[]; }
    },
    onLeave: function(retval) {
      if (retval.toInt32() !== 0) return;
      for (var i=0;i<this.plain.length;i++) {
        var chunk=this.plain[i], temporary=Memory.alloc(chunk.bytes.byteLength);
        temporary.writeByteArray(chunk.bytes);
        emit(name,'send',temporary,chunk.length,'',this.key);
      }
    }
  });
  return true;
}

function hookDecryptMessage(name) {
  var addr = resolveExport(name);
  if (!addr) return false;
  Interceptor.attach(addr, {
    onEnter: function (args) { this.context=args[0]; this.msg = args[1]; },
    onLeave: function (retval) {
      if (retval.toInt32() !== 0) return;
      var key = 'sspi:' + this.context.toString();
      try { eachDataBuffer(this.msg, function (pv, cb) { emit(name, 'recv', pv, cb, '', key); }); } catch (e) {}
    },
  });
  return true;
}

// ---- OpenSSL key-log observer ----------------------------------------------
// Never install a JS NativeCallback into application-owned SSL_CTX objects:
// those objects may outlive script detach, leaving a dangling executable pointer.
// Observe callbacks the application already owns. Interceptor restores its own
// patches safely when the script unloads; native TLS data capture is independent.
function installKeylog() {
  var setter=resolveExport('SSL_CTX_set_keylog_callback');
  if (!setter) return false;
  var attached=Object.create(null);
  Interceptor.attach(setter, {
    onEnter: function(args) {
      var callback=args[1];if(callback.isNull())return;
      var key=callback.toString();if(attached[key])return;
      try {
        Interceptor.attach(callback,{onEnter:function(values){try {var line=values[1].readUtf8String();if(line)send({event:'keylog',msg:line});}catch(e){}}});
        attached[key]=true;
      }catch(e){}
    }
  });
  return true;
}

var definitions = [
  ['SSL_write', hookSSLWrite], ['SSL_read', hookSSLRead],
  ['SSL_write_ex', hookSSLWriteEx], ['SSL_read_ex', hookSSLReadEx],
  ['PR_Write', hookPRWrite], ['PR_Read', hookPRRead],
  ['gnutls_record_send', hookGnuSend], ['gnutls_record_recv', hookGnuRecv],
  ['EncryptMessage', hookEncryptMessage], ['DecryptMessage', hookDecryptMessage]
];
var installed = Object.create(null), installing = false, keylogObserved = false;
function installAvailableHooks() {
  if (installing) return;
  installing = true;
  var before = hooked.length;
  try {
    definitions.forEach(function(h) { if (installed[h[0]]) return; try { if(h[1](h[0])) {installed[h[0]]=true;hooked.push(h[0]);} } catch(e) {} });
    if (!keylogObserved) { try { if(installKeylog()) {keylogObserved=true;hooked.push('SSL_CTX_keylog_observer');} } catch(e){} }
    [['SSL_free','ssl:'],['PR_Close','pr:'],['gnutls_deinit','gnu:'],['DeleteSecurityContext','sspi:']].forEach(function(item){if(installed[item[0]])return;try {var address=resolveExport(item[0]);if(address){retireStream(item[0],item[1]);installed[item[0]]=true;}} catch(e){} });
    if (hooked.length && (before!==hooked.length || before===0)) send({event:'ready',hooked:hooked});
  } finally {installing=false;}
}
installAvailableHooks();
// Spawned apps often load their TLS library after the initial agent is ready.
// Install against new modules before their first application requests.
if (typeof Process.attachModuleObserver === 'function') {
  globalThis.__lansuTLSModules = Process.attachModuleObserver({onAdded:function(){installAvailableHooks();}});
} else {
  ['LoadLibraryW','LoadLibraryExW','dlopen','android_dlopen_ext'].forEach(function(name){try {var address=resolveExport(name);if(address)Interceptor.attach(address,{onLeave:function(result){if(!result.isNull())installAvailableHooks();}});}catch(e){} });
}
if (!hooked.length) send({event:'status',stage:'waiting_symbols',msg:'waiting for a supported TLS module'});
