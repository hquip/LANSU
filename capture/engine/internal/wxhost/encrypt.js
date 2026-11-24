// Encrypt-gate bypass agent for the WMPF runtime (flue.dll).
//
// The applet manager rejects a launch when the package is not encrypted:
//
//	[E][...] : force encrypt enabled, rejecting non encrypted LaunchApplet.
//
// The check is a plain branch pair in the applet-manager dispatch function:
//
//	cmp byte ptr [rdi+0x37], 0     ; 80 7F 37 00
//	je  <encrypt-check-block>      ; 0F 84 rel32
//	...                            ; accept path
//	<encrypt-check-block>:
//	test byte ptr [rdi+0x10], 4    ; F6 47 10 04
//	je  <reject-path>              ; -> logs the message above
//
// Both conditional byte sequences are stable across builds because they are
// generated from the same C++ source with the same field offsets, unlike the
// per-version absolute offsets the CDP agent needs. The agent therefore scans
// instead of using an offset table, and verifies the branch target before
// touching anything.
//
// Patching the four-byte cmp+je with an unconditional short jump forces the
// accept path. The original bytes are kept so the patch can be reverted.
//
// The agent is idempotent: re-injecting it into an already patched process is
// reported as success, because patching twice is meaningless but harmless.
//
// NOTE: this file is loaded verbatim by Frida's V8, so it must stay plain
// JavaScript - no TypeScript annotations, no interfaces, no type casts.

var PATTERN = "80 7F 37 00 0F 84"; // cmp byte [rdi+0x37],0 ; je rel32
var CHECK_BLOCK = [0xf6, 0x47, 0x10, 0x04]; // test byte [rdi+0x10],4
var PATCHED = "EB ?? 90 90"; // what the cmp+je becomes after patching

// GATE_CMP is the four bytes a patch displaces (cmp byte [rdi+0x37],0). It is
// fixed by the struct layout, so a gate found in already-patched form can still
// be restored byte for byte.
var GATE_CMP = [0x80, 0x7f, 0x37, 0x00];

// PROLOGUE is the function entry that contains the gate:
//
//	push r14 / push rsi / push rdi / push rbx / sub rsp,0x1a8
//
// It is what lets the agent recognize a gate whose cmp bytes are already gone,
// i.e. one an earlier session patched.
var PROLOGUE = "41 56 56 57 53 48 81 EC A8 01 00 00";

var patches = [];

function log(line) {
  send({ event: "log", kind: "log", line: String(line) });
}

function hexPtr(p) {
  return "0x" + p.toString(16);
}

function bytesToHex(arr) {
  var out = [];
  for (var i = 0; i < arr.length; i++) {
    out.push((arr[i] + 0x100).toString(16).slice(1));
  }
  return out.join(" ");
}

function parseBytes(spec) {
  var parts = spec.split(" ");
  var out = [];
  for (var i = 0; i < parts.length; i++) {
    out.push(parseInt(parts[i], 16));
  }
  return out;
}

function matchesAt(addr, want) {
  var got;
  try {
    got = new Uint8Array(addr.readByteArray(want.length));
  } catch (e) {
    return false;
  }
  if (got.length !== want.length) return false;
  for (var i = 0; i < want.length; i++) {
    if (got[i] !== want[i]) return false;
  }
  return true;
}

// findGate locates the unpatchted encrypt gate and returns the cmp+je address
// together with the branch target.
function findGate(base, size) {
  var found = [];
  var matches = Memory.scanSync(base, size, PATTERN);
  for (var i = 0; i < matches.length; i++) {
    var at = matches[i].address;
    var disp;
    try {
      disp = at.add(6).readS32();
    } catch (e) {
      continue;
    }
    var target = at.add(10).add(disp);
    if (!matchesAt(target, CHECK_BLOCK)) continue;
    found.push({ at: at, target: target });
  }
  if (found.length === 0) return null;
  if (found.length > 1) {
    log("multiple gate candidates: " + found.length + "; using the first");
  }
  return found[0];
}

// findPatched looks for the same gate after an earlier session already forced
// the branch: the prologue is intact but the cmp+je is now a short jump.
function findPatched(base, size) {
  var want = parseBytes(PATCHED);
  var hits = Memory.scanSync(base, size, PROLOGUE);
  for (var i = 0; i < hits.length; i++) {
    var fnStart = hits[i].address;
    var window = Memory.scanSync(fnStart, 0x400, PATCHED);
    for (var j = 0; j < window.length; j++) {
      var at = window[j].address;
      var got;
      try {
        got = new Uint8Array(at.readByteArray(4));
      } catch (e) {
        continue;
      }
      if (got.length !== 4 || got[0] !== 0xeb || got[2] !== 0x90 || got[3] !== 0x90) continue;
      if (got[1] <= 0 || got[1] > 0x7f) continue;
      // The jump must land inside the same function.
      var dest = at.add(2).add(got[1]);
      if (dest.compare(fnStart) < 0 || dest.compare(fnStart.add(0x800)) > 0) continue;
      return at;
    }
  }
  return null;
}

function applyGate(base, size) {
  var gate = findGate(base, size);
  if (gate === null) {
    var done = findPatched(base, size);
    if (done !== null) {
      log("encrypt gate already forced at " + hexPtr(done) + " (earlier session)");
      // Adopt the foreign patch so revert can still restore the branch. The
      // displaced bytes only ever held the cmp, whose displacement byte is the
      // one the scanner matched (0x37); the following je and its rel32 are
      // untouched, so the original instruction is fully reconstructible.
      patches.push({ name: "encrypt-gate", addr: done, original: GATE_CMP, foreign: true });
      return true;
    }
    log("encrypt gate signature absent; nothing to patch in this build");
    return false;
  }
  var accept = gate.at.add(10);
  var rel = accept.sub(gate.at.add(2)).toInt32();
  if (rel <= 0 || rel > 0x7f) {
    log("gate branch is out of short-jump range: " + rel);
    return false;
  }
  var original = gate.at.readByteArray(4);
  var patched = [0xeb, rel, 0x90, 0x90];
  Memory.patchCode(gate.at, 4, function (code) {
    code.writeByteArray(patched);
  });
  patches.push({ name: "encrypt-gate", addr: gate.at, original: original });
  var now = new Uint8Array(gate.at.readByteArray(4));
  var ok = now[0] === 0xeb && now[1] === rel;
  log("encrypt gate patched at " + hexPtr(gate.at) + " -> " + bytesToHex(now) +
      (ok ? "" : " (read-back mismatch)"));
  return ok;
}

function revertAll() {
  var n = 0;
  for (var i = 0; i < patches.length; i++) {
    var p = patches[i];
    if (p.original === null) continue;
    var original = new Uint8Array(p.original);
    Memory.patchCode(p.addr, 4, function (code) {
      code.writeByteArray(original);
    });
    var now = new Uint8Array(p.addr.readByteArray(4));
    log("encrypt gate reverted at " + hexPtr(p.addr) + " -> " + bytesToHex(now));
    n++;
  }
  patches.length = 0;
  return n;
}

function findRuntimeModule() {
  return Process.findModuleByName("flue.dll") || Process.findModuleByName("WeChatAppEx.exe");
}

function hookNames() {
  var out = [];
  for (var i = 0; i < patches.length; i++) {
    out.push(patches[i].name + "@" + hexPtr(patches[i].addr));
  }
  return out;
}

function main() {
  var mod = findRuntimeModule();
  if (mod === null) {
    log("neither flue.dll nor WeChatAppEx.exe is loaded in this process");
    send({ event: "result", ok: false, reason: "module-not-loaded" });
    send({ event: "error", msg: "runtime module not loaded in pid" });
    return;
  }
  log("module " + mod.name + " base=" + hexPtr(mod.base) + " size=0x" + mod.size.toString(16));
  var ok = applyGate(mod.base, mod.size);
  send({
    event: "result",
    ok: ok,
    module: mod.name,
    base: hexPtr(mod.base),
    patched: ok ? hookNames() : [],
  });
  // capx marks a hook session ready only after the agent reports it.
  send({
    event: ok ? "ready" : "error",
    msg: ok ? "" : "encrypt gate not found in this runtime build",
    hooks: hookNames(),
  });
}

rpc.exports = {
  status: function () {
    return { patched: hookNames() };
  },
  apply: function () {
    var mod = findRuntimeModule();
    if (mod === null) return false;
    return applyGate(mod.base, mod.size);
  },
  revert: function () {
    return revertAll();
  },
};

main();
