// Frida agent that brings the iLink service up inside a self-hosted WMPF
// browser process and then emits an applet launch through it.
//
// The launch path ends in an iLink message, not in a mojo handshake.
// flue.dll's LaunchApplet handler assembles a request and hands it to the
// process-wide ILinkServiceInstance; that instance is created lazily by
// EnsureILinkService. Without it every launch fast-fails with
// STATUS_INVALID_FAST_FAIL_CODE, which is a failed CHECK() and therefore
// bypasses the exception dispatcher - there is nothing to catch and no stack to
// read afterwards.
//
// The three stages have to run on the browser's own UI thread, spread across
// separate message-pump ticks:
//
//  1. EnsureILinkService(browsingService). Besides creating the instance this
//     makes the browser spawn the flue.mojom.ILinkServiceHost utility that will
//     receive the messages, so the send stage must wait for it.
//  2. Force the two login-state bytes in the shared config object and open the
//     encrypt gate. A self-hosted host has no account snapshot, so without the
//     bytes the send function returns early with ": no login status, dropped."
//  3. Emit StartILinkLaunchApplet with the app id.
//
// Doing all three in one tick fails: the binder of the freshly created instance
// is not connected yet, and the resulting CHECK() failure is unrecoverable.
//
// Thread discipline is the subtle part, and getting it wrong looks like success:
//
//  * EnsureILinkService is UI-thread bound. Called anywhere else it kills the
//    process, so stage 1 must stay in the pump callback.
//  * emit may not run in the pump callback either - the reentrancy guard turns
//    the call into a no-op, so emit returns a stale register value while its body
//    never executed. It also needs a stack far larger than the pump's. Stage 3
//    therefore runs on a dedicated 8 MB thread.
//  * That leaves gate, which calls EnsureILinkService from the emit thread. The
//    stub installed after stage 1 hands it the instance the pump published.
//
// The RVA values are injected by the Go side, which derives them from a string
// xref and the encrypt-gate pattern rather than from a per-version table.
//
// NOTE: loaded verbatim by Frida's V8, so plain JavaScript only.

var ensureRVA = __ENSURE__;
var emitRVA = __EMIT__;
var shimPath = __SHIM__;
var shimDir = __SHIMDIR__;
var appID = __APPID__;
// emit needs "{}" as the launch options document. It is a constant here because
// the field is copied out by the send function, so a caller-supplied value would
// have to be validated the same way the browser validates it.
var launchOptions = __OPTS__;
// Stage spacing, in milliseconds. It has to stay short: browser code tears the
// iLink service down again a few hundred milliseconds after it is created, and
// the send has to happen while that instance is still the published one. The
// value is not zero because the patch stage must not share a pump callback with
// the ensure stage - ensure publishes the instance from inside that call.
var gapMs = 50;

var BASE = null;
var held = [];
var state = { phase: "idle", note: "", ensure: "", emit: "", ctx: "", kids: 0, chan: "" };
var ticks = 0;
var stage = 0;
var nextAt = 0;
var svc = ptr(0);
var inst = ptr(0);
// The published instance and the live mojo channel read off it, captured on the
// pump the moment ensure returns. The container slot is cleared again shortly
// after by browser code, and doEmit runs on another thread by then, so it cannot
// re-read either of them: it has to be handed what the pump saw.
var savedInst = ptr(0);
var savedChan = ptr(0);
function note(text) {
  state.note = String(text);
}

function fbInline(value) {
  // A folly::fbstring of at most 23 bytes lives inline: the bytes sit at +0, the
  // size at +0x10 and the capacity at +0x18, and the byte at +0x17 carries the
  // small-string category, which for a short string is 23 minus the length -
  // downstream reads the length back out of that byte.
  var b = flueNew(0x40);
  b.writeByteArray(new Uint8Array(0x40));
  for (var i = 0; i < value.length; i++) {
    b.add(i).writeU8(value.charCodeAt(i) & 0xff);
  }
  b.add(0x17).writeU8(23 - value.length);
  held.push(b);
  return b;
}

function fbInto(dst, value) {
  // Same inline layout, but written into memory the caller owns: gate reads the
  // app id directly out of request+0x18 instead of following a pointer.
  for (var i = 0; i < value.length; i++) {
    dst.add(i).writeU8(value.charCodeAt(i) & 0xff);
  }
  dst.add(0x17).writeU8(23 - value.length);
  return dst;
}

function flueNew(size) {
  // Every structure handed to flue is eventually released by flue's own
  // PartitionAlloc, which resolves a pointer to its slot span through
  // [[0xdc62110 + pool*8] + (ptr & ~0x1fffff)] and faults at flue!0x3d67565 when
  // the pointer did not come from that allocator. Frida's Memory.alloc pages
  // never do. flue!0x574d260 is its operator new: allocate through it and the
  // release path can find the span again.
  var alloc = new NativeFunction(BASE.add(0x574D260), "pointer", ["uint64"]);
  var p = alloc(size);
  if (p.isNull()) {
    throw new Error("flue operator new returned null for " + size);
  }
  return p;
}

function container() {
  try {
    var c = BASE.add(0xDC62DE8).readPointer();
    if (c.isNull()) {
      return "glob=0";
    }
    return c.toString();
  } catch (e) {
    return "<bad>";
  }
}

function publishedInstance() {
  // The instance lives at container+0x28; EnsureILinkService publishes it there
  // and ShutDownILinkService clears it, so callers must re-read rather than cache.
  try {
    var c = BASE.add(0xDC62DE8).readPointer();
    if (c.isNull()) {
      return ptr(0);
    }
    return c.add(0x28).readPointer();
  } catch (e) {
    return ptr(0);
  }
}

function loadShim() {
  var setDir = new NativeFunction(
    Module.getExportByName("kernel32.dll", "SetDllDirectoryW"), "int", ["pointer"]);
  var load = new NativeFunction(
    Module.getExportByName("kernel32.dll", "LoadLibraryW"), "pointer", ["pointer"]);
  if (shimDir.length > 0) {
    setDir(Memory.allocUtf16String(shimDir));
  }
  var handle = load(Memory.allocUtf16String(shimPath));
  if (handle.isNull()) {
    throw new Error("LoadLibraryW failed: " + shimPath);
  }
  // Loading is not initialising. The shim carries mojo as a set of thunks whose
  // table is empty until its own embedder initialiser runs, and every thunk
  // checks the state word first: most require 0x19, CreateMessagePipe 0x29, the
  // send thunk 0x31. Below the threshold the thunk prints "Mojo has not been
  // initialized" and executes int3, which from outside looks like the browser
  // dying at ensure with no log and no return value. The initialiser takes one
  // four-byte config (all zero for the default core) and leaves 0x178 in the state
  // word with all sixteen thunk slots filled.
  var init = new NativeFunction(handle.add(0x2235A0), "void", ["pointer"]);
  var cfg = Memory.alloc(4);
  cfg.writeByteArray([0, 0, 0, 0]);
  init(cfg);
  var st = handle.add(0x5CCD78).readU32();
  var slots = 0;
  for (var i = 0; i < 16; i++) {
    if (!handle.add(0x5CCD80 + i * 8).readPointer().isNull()) {
      slots++;
    }
  }
  note("mojo=0x" + st.toString(16) + " slots=" + slots);
  return handle;
}

function doEnsure() {
  state.phase = "ensure";
  var shim = loadShim();
  // GetBrowsingService is the only entry point the shim exports that yields the
  // object EnsureILinkService expects.
  svc = new NativeFunction(shim.add(0xCC890), "pointer", [])();
  if (svc.isNull()) {
    state.phase = "no-browsing-service";
    return;
  }
  var ensure = new NativeFunction(BASE.add(ensureRVA), "pointer", ["pointer"]);
  inst = ensure(svc);
  state.ensure = inst.toString();
  if (inst.isNull()) {
    state.phase = "ensure-null";
    return;
  }
  state.phase = "ensured";
}

function doPatch() {
  state.phase = "patch";
  // The encrypt gate is the same branch the offline scanner reports; opening it
  // is what lets a plain package through. Patch before any Interceptor touches
  // this address, because attaching there would replace the first bytes with a
  // jump and silently defeat the patch.
  var at = BASE.add(0x264E128);
  var raw = new Uint8Array(at.readByteArray(4));
  if (raw[0] === 0x80 && raw[1] === 0x7f) {
    Memory.patchCode(at, 4, function (code) {
      code.writeByteArray([0xeb, 0x08, 0x90, 0x90]);
    });
  }
  var cfg = BASE.add(0xDC62C38);
  cfg.add(0x131).writeU8(1);
  cfg.add(0x132).writeU8(1);
  // Those two bytes do not hold: cfg is one object shared by the whole module and
  // browser code rewrites them back to zero between this stage and gate reading
  // them (measured: 1,1 at emit's entry, 0,0 by the time assemble runs). So
  // neutralise gate's own branch instead of racing the write: 0x264E0F9 is
  // "je dropped" and six NOPs make the login-status test unconditional.
  var drop = BASE.add(0x264E0F9);
  var db = new Uint8Array(drop.readByteArray(2));
  if (db[0] === 0x0f && db[1] === 0x84) {
    Memory.patchCode(drop, 6, function (code) {
      code.writeByteArray([0x90, 0x90, 0x90, 0x90, 0x90, 0x90]);
    });
  }
  // ShutDownILinkService releases the published instance between ensure and
  // emit, so gate would rebuild one that no utility ever bound to. Returning
  // early from it keeps the pump's instance alive for the send.
  var shut = BASE.add(0x2647F40);
  if (shut.readU8() !== 0xc3) {
    Memory.patchCode(shut, 1, function (code) { code.writeU8(0xc3); });
  }
  // A self-hosted browser has no crash handler: Weixin.exe starts the official
  // one with a crashpad_monitor pipe, and we start this process ourselves. Flue's
  // crashpad client therefore decides the handler "failed to launch" and calls
  // TerminateProcess(GetCurrentProcess(), 0xFFFF7001) a fraction of a second after
  // emit returns, with every child already exited 0. Skipping just that call is
  // not enough - the two calls before it still run and fault. Jumping from the
  // tail's first byte (0x8349ECD) to the function's own epilogue (0x8349EEE)
  // skips the whole tail with one five-byte relative jump, which leaves the stack
  // balanced because nothing between the two touches rsp.
  var tail = BASE.add(0x8349ECD);
  var epilogue = BASE.add(0x8349EEE);
  var tb = new Uint8Array(tail.readByteArray(1));
  if (tb[0] === 0xe8) {
    var rel = epilogue.sub(tail).sub(5).toInt32() >>> 0;
    Memory.patchCode(tail, 5, function (code) {
      code.writeByteArray([0xe9, rel & 0xff, (rel >>> 8) & 0xff,
                           (rel >>> 16) & 0xff, (rel >>> 24) & 0xff]);
    });
  }
  state.phase = "patched";
}

function doEmit() {
  state.phase = "emit";
  // Argument shape taken from the browser's own call site at flue!0x26927eb:
  //   rcx = &pair slot (0xdcb7478)   rdx = request source   r8 = &options
  //   r9  = &dispatch slot
  // emit reads [rcx] as a refcounted lifetime token and [rcx+8] as the request it
  // hands to gate, copies the 0x28-byte options block into the callback object,
  // and moves the dispatch slot out. Passing anything else (a dereferenced pair, a
  // zeroed out-parameter) shifts every later field by one and faults downstream.
  var pairSlot = BASE.add(0xDCB7478);
  var token = pairSlot.readPointer();
  // assemble reads the request fields from the second argument: +0x10 is the flags
  // word, +0x18 the app id, +0x20 the launch options, +0x28 the descriptor override
  // (must stay zero so the built-in descriptor is used) and +0x30 the protocol
  // ceiling. The id and the options are inline fbstrings, so they share the buffer
  // with those fields.
  var src = fbInline(appID);
  src.add(0x10).writeU32(0);
  fbInto(src.add(0x18), appID);
  fbInto(src.add(0x20), launchOptions);
  src.add(0x28).writePointer(ptr(0));
  src.add(0x30).writeU32(0x65d);

  // Options block, shaped exactly like the browser's: a flag byte at +0, zero at
  // +1..+3, -1 at +4, zeros after that.
  var opts = flueNew(0x28);
  opts.writeByteArray(new Uint8Array(0x28));
  held.push(opts);
  opts.add(4).writeU32(0xffffffff);

  // Dispatch slot: gate moves it out and hands it to the send method as the event
  // sink it reports the launch result back through. The browser builds the same
  // refcounted closure at flue!0x2692761; a null slot faults the send.
  var sink = flueNew(0x40);
  sink.writeByteArray(new Uint8Array(0x40));
  held.push(sink);
  sink.writeU32(1);
  sink.add(8).writePointer(BASE.add(0x4c3710));
  sink.add(0x10).writePointer(BASE.add(0x20d25e0));
  sink.add(0x18).writePointer(BASE.add(0x2608050));
  sink.add(0x20).writePointer(BASE.add(0x2692e10));
  var sinkSlot = flueNew(16);
  sinkSlot.writeByteArray(new Uint8Array(16));
  held.push(sinkSlot);
  sinkSlot.writePointer(sink);

  if (token.isNull()) {
    // In a self-hosted browser nothing ever creates this pair, because it is
    // normally built by the caller that also owns the applet. Seed it: the same
    // refcounted header the pair constructor at flue!0x2d0bef0 writes, with the
    // request linked at +8.
    var pair = flueNew(0x78);
    pair.writeByteArray(new Uint8Array(0x78));
    held.push(pair);
    pair.writeU32(1);
    pair.add(8).writePointer(src);
    pairSlot.writePointer(pair);
    token = pair;
    note("seeded-pair");
  } else {
    pairSlot.add(8).writePointer(src);
  }
  state.chan = pairSlot.readPointer().toString();

  var out = flueNew(16);
  out.writeByteArray(new Uint8Array(16));
  held.push(out);

  var emit = new NativeFunction(BASE.add(emitRVA), "pointer",
                                ["pointer", "pointer", "pointer", "pointer"]);
  var rv = emit(pairSlot, src, opts, sinkSlot);
  state.emit = rv.toString();
  state.ctx = container();
  state.phase = "emitted";
}

function waitFlue(then) {
  var tries = 0;
  var timer = setInterval(function () {
    tries++;
    var m = null;
    try {
      m = Process.getModuleByName("flue.dll");
    } catch (e) {
      m = null;
    }
    if (m !== null) {
      clearInterval(timer);
      BASE = m.base;
      then();
      return;
    }
    if (tries > 600) {
      clearInterval(timer);
      state.phase = "no-flue";
    }
  }, 50);
}

// emit(0x2D0AD00) must run inline on the browser main thread. The send method it
// reaches records the calling thread id in the remote (+0x1e4) and compares it
// against whoever calls next, then IMMEDIATE_CRASH()es on a mismatch (int 29h ->
// 0xC00000FF) with no diagnostic. A dedicated large-stack thread has the stack
// but the wrong sequence and is therefore always fatal, so this helper is kept
// only for callers that need a thread and must not be used for emit.
function onBigStack(fn) {
  var cb = new NativeCallback(function () {
    try {
      fn();
    } catch (e) {
      state.phase = "error";
      note(e.message);
    }
    return 0;
  }, "ulong", ["pointer"]);
  held.push(cb);
  var createThread = new NativeFunction(
    Module.getExportByName("kernel32.dll", "CreateThread"),
    "pointer", ["pointer", "ulong", "pointer", "pointer", "ulong", "pointer"]);
  var tid = Memory.alloc(4);
  held.push(tid);
  createThread(ptr(0), 8 * 1024 * 1024, cb, ptr(0), 0, tid);
}

// gate calls EnsureILinkService itself, and that function only works on the UI
// thread. Once the pump has published an instance, replacing it with a stub that
// returns that instance lets gate's internal call succeed off-thread instead of
// rebuilding the service in the wrong context.
function stubEnsure(instance) {
  var cb = new NativeCallback(function () { return instance; }, "pointer", ["pointer"]);
  held.push(cb);
  try {
    Interceptor.replace(BASE.add(ensureRVA), cb);
    state.phase = "ensured";
  } catch (e) {
    state.phase = "ensure-stub-failed";
    note(e.message);
  }
}

waitFlue(function () {
  // The pump hook is only armed once flue.dll exists, because every address above
  // is resolved against its base.
  Interceptor.attach(Module.getExportByName("user32.dll", "PeekMessageW"), {
    onEnter: function () {
      ticks++;
      try {
        if (stage === 0 && ticks >= 8) {
          stage = 1;
          nextAt = Date.now() + gapMs;
          doEnsure();
          if (state.phase === "ensured") {
            var live = publishedInstance();
            if (!live.isNull()) {
              // Keep the instance and channel now: by the time the emit stage runs
              // the container slot can already be empty, and reading a stale slot
              // would hand gate a null remote that faults inside the mojo write.
              savedInst = live;
              savedChan = live.add(8).readPointer();
              state.chan = savedChan.toString();
              stubEnsure(live);
            }
          }
          return;
        }
        if (stage === 1 && Date.now() >= nextAt) {
          stage = 2;
          nextAt = Date.now() + gapMs;
          doPatch();
          return;
        }
        if (stage === 2 && Date.now() >= nextAt) {
          stage = 3;
          // Sequence affinity: the send method records the calling thread id in the
          // remote (+0x1e4) and compares it against whoever calls next, then
          // IMMEDIATE_CRASH()es on a mismatch (int 29h -> 0xC00000FF). The pump
          // callback already runs on the browser main thread, which is the sequence
          // owner, so emit belongs here. A dedicated thread has the stack but the
          // wrong sequence and fast-fails with no diagnostic.
          state.phase = "emit";
          try {
            doEmit();
          } catch (e) {
            state.phase = "emit-threw";
            note(e.message);
          }
        }
      } catch (e) {
        state.phase = "error";
        note(e.message);
      }
    }
  });
  state.phase = "armed-waiting-for-pump";
  // capx only marks a session ready once the agent reports it; without this the
  // session stays in the "loaded" state and status RPCs are never answered.
  send({ event: "ready" });
});

rpc.exports = {
  status: function () {
    // The container is re-read on every call: EnsureILinkService publishes the
    // instance into it, and ShutDownILinkService pulls it back out, so a live
    // read is what tells an operator whether the instance is still up.
    var live = "";
    try {
      live = container();
    } catch (e) {
      live = "<bad>";
    }
    return {
      phase: state.phase,
      note: state.note,
      ensure: state.ensure,
      emit: state.emit,
      ctx: live,
      chan: state.chan,
      ticks: ticks
    };
  }
};
