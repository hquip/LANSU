package wxhook

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRedirectAgentMockIPv4IPv6AndExplicitProtocol(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required for the isolated Frida JS fixture")
	}
	script, err := renderRedirectAgentWithOptions(CaptureOptions{Port: 18443, ExplicitPort: 18444, UpstreamProxy: "http://127.0.0.1:7897"})
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "redirect.js")
	if err := os.WriteFile(path, script, 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, "redirect_mock.cjs", path)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("isolated agent fixture: %v\n%s", err, out)
	} else {
		t.Log(string(out))
	}
}

func TestCaptureOptionsRequireVerifiedHTTPIPv4LoopbackShape(t *testing.T) {
	for _, upstream := range []string{"https://127.0.0.1:7897", "socks5://127.0.0.1:7897", "http://localhost:7897", "http://203.0.113.4:7897", "http://[::1]:7897", "http://user:password@127.0.0.1:7897", "http://127.0.0.1:7897/path", "http://127.0.0.1:7897?x=y", "http://127.0.0.1:18443", "http://127.0.0.1:18444"} {
		t.Run(upstream, func(t *testing.T) {
			if _, err := renderRedirectAgentWithOptions(CaptureOptions{Port: 18443, ExplicitPort: 18444, UpstreamProxy: upstream}); err == nil {
				t.Fatal("unsupported/ambiguous upstream accepted")
			}
		})
	}
	if _, err := renderRedirectAgentWithOptions(CaptureOptions{Port: 18443, ExplicitPort: 18444}); err == nil {
		t.Fatal("explicit bridge without upstream accepted")
	}
	if _, err := renderRedirectAgentWithOptions(CaptureOptions{Port: 18443, UpstreamProxy: "http://127.0.0.1:7897"}); err == nil {
		t.Fatal("upstream without separate explicit bridge accepted")
	}
}

func TestRedirectAgentMockIPv6AllPortsAndQUIC(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("Node is required for the isolated Frida JS fixture")
	}
	script, err := renderRedirectAgentWithOptions(CaptureOptions{
		Port:         18443,
		PortV6:       18445,
		AllPorts:     true,
		RedirectQUIC: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	scriptPath := filepath.Join(t.TempDir(), "redirect_v6.js")
	if err := os.WriteFile(scriptPath, script, 0600); err != nil {
		t.Fatal(err)
	}
	harness := `
const fs = require('node:fs');
const vm = require('node:vm');
const assert = require('node:assert/strict');
const source = fs.readFileSync(process.argv[2], 'utf8');
class Pointer {
  constructor(buffer, offset=0) { this.buffer=buffer; this.offset=offset; }
  add(n){return new Pointer(this.buffer,this.offset+n)}
  isNull(){return false}
  readU8(){return this.buffer.readUInt8(this.offset)}
  writeU8(n){this.buffer.writeUInt8(n,this.offset)}
  readU16(){return this.buffer.readUInt16LE(this.offset)}
  writeU16(n){this.buffer.writeUInt16LE(n,this.offset)}
  readU32(){return this.buffer.readUInt32LE(this.offset)}
  readS32(){return this.buffer.readInt32LE(this.offset)}
  writeS32(n){this.buffer.writeInt32LE(n,this.offset)}
}
const messages=[];
let socketType=1;
const context={
  send:m=>messages.push(JSON.parse(JSON.stringify(m))),
  setInterval:()=>0,
  Process:{getModuleByName(name){return {findExportByName(symbol){return name==='mswsock.dll'?null:{name:symbol,toString(){return symbol}}}}}},
  Module:{},
  Memory:{alloc:n=>new Pointer(Buffer.alloc(n))},
  NativeFunction:function(){return function(socket,level,opt,value,len){value.writeS32(socketType);return 0}},
  Interceptor:{attach(){}},
};
vm.createContext(context); vm.runInContext(source, context);
const port = p => (p.add(2).readU8() << 8) | p.add(3).readU8();
function v4(p, ip) {
  const buf = Buffer.alloc(16, 0); const ptr = new Pointer(buf);
  ptr.writeU16(2); ptr.add(2).writeU8(p>>>8); ptr.add(3).writeU8(p&255);
  ip.split('.').forEach((n,i)=>ptr.add(4+i).writeU8(Number(n)));
  return ptr;
}
function v6(p, bytes16, scope=7) {
  const buf = Buffer.alloc(28, 0); const ptr = new Pointer(buf);
  ptr.writeU16(23); ptr.add(2).writeU8(p>>>8); ptr.add(3).writeU8(p&255);
  bytes16.forEach((b,i)=>ptr.add(8+i).writeU8(b));
  buf.writeUInt32LE(scope, 24);
  return ptr;
}
// 1. Custom IPv4 TCP port 8443 captured; DNS 53 skipped
const r8443 = context.redirectedAddress({}, v4(8443, '203.0.113.10'), 16);
assert.equal(port(r8443), 18443);
assert.deepEqual([...r8443.buffer.subarray(4,8)], [127,0,0,1]);
assert.equal(context.redirectedAddress({}, v4(53, '8.8.8.8'), 16), null);
assert.equal(context.redirectedAddress({}, v4(853, '8.8.8.8'), 16), null);
assert.equal(context.redirectedAddress({}, v4(5353, '224.0.0.251'), 16), null);
// 2. IPv6 TCP 443 and 8443 redirected to [::1]:18445 with zeroed scope_id
const pubV6 = [0x24,0x0e,0,0,0,0,0,0,0,0,0,0,0,0,0,0x2b];
const rv6 = context.redirectedAddress({}, v6(8443, pubV6, 9), 28);
assert.equal(rv6.readU16(), 23);
assert.equal(port(rv6), 18445);
assert.deepEqual([...rv6.buffer.subarray(8,24)], [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]);
assert.equal(rv6.buffer.readUInt32LE(24), 0, 'scope_id must be zeroed for ::1');
// 3. IPv6 loopback ::1 and ::ffff:127.0.0.1 left untouched
assert.equal(context.redirectedAddress({}, v6(443, [0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1]), 28), null);
assert.equal(context.redirectedAddress({}, v6(443, [0,0,0,0,0,0,0,0,0,0,0xff,0xff,127,0,0,1]), 28), null);
// 4. UDP 443 QUIC redirected on IPv4 & IPv6; UDP 53 untouched
socketType = 2;
const quic4 = context.redirectedAddress({}, v4(443, '203.0.113.10'), 16);
assert.equal(port(quic4), 18443);
const quic6 = context.redirectedAddress({}, v6(443, pubV6, 5), 28);
assert.equal(port(quic6), 18445);
assert.equal(context.redirectedAddress({}, v4(53, '8.8.8.8'), 16), null);
assert.equal(context.redirectedAddress({}, v4(8443, '203.0.113.10'), 16), null);
console.log('PASS redirect mock v6+allports+quic');
`
	harnessPath := filepath.Join(t.TempDir(), "harness.cjs")
	if err := os.WriteFile(harnessPath, []byte(harness), 0600); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(node, harnessPath, scriptPath)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("v6+allports+quic fixture: %v\n%s", err, out)
	} else {
		t.Log(string(out))
	}
}
