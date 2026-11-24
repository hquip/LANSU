package wxhost

import (
	"bytes"
	_ "embed"
	"encoding/binary"
	"fmt"
	"os"
	"strings"
)

// The applet launch path ends in an iLink message, not in a mojo handshake.
//
// flue.dll's LaunchApplet handler assembles a request and hands it to a
// process-wide ILinkServiceInstance. That instance is created lazily by
// EnsureILinkService, and until it exists every launch attempt on a self-hosted
// host fast-fails with STATUS_INVALID_FAST_FAIL_CODE (0xC00000FF), because
// CHECK() failures in Chromium bypass the exception dispatcher entirely.
//
// Three steps therefore have to happen in order, all on the browser's own UI
// thread:
//
//  1. EnsureILinkService(browsingService) creates the instance. This also makes
//     the browser spawn the flue.mojom.ILinkServiceHost utility that receives
//     the messages, so it must complete before anything is sent.
//  2. The two login-state branches in the send function are forced open. Without
//     the patch the function returns early with ": no login status, dropped."
//     because a self-hosted host has no account snapshot to read.
//  3. StartILinkLaunchApplet is emitted with the app id.
//
// Calling all three in one pump tick fails: the send function's binder is not
// connected yet, and the resulting CHECK() failure is an unrecoverable fast-fail.
// The agent therefore stages them across separate message-pump ticks.
//
// None of the addresses below are hard-coded. Each is derived from a byte
// pattern or a string reference, so a runtime update that moves code around
// still resolves:
//
//	EnsureILinkService  <- owner of the xref to "flue.mojom.ILinkServiceHost"
//	StartILinkLaunchApplet <- owner of the xref to "StartILinkLaunchApplet"
//	send function       <- owner of the encrypt-gate branch already located by
//	                       ScanEncryptGate, whose address is build-independent
type ILinkOffsets struct {
	Binary      string `json:"binary"`
	Product     string `json:"product,omitempty"`
	GateRVA     string `json:"gate_rva,omitempty"`
	EnsureRVA   string `json:"ensure_rva,omitempty"`
	EmitRVA     string `json:"emit_rva,omitempty"`
	Found       bool   `json:"found"`
	EnsureBytes string `json:"ensure_bytes,omitempty"`
	EmitBytes   string `json:"emit_bytes,omitempty"`
	Note        string `json:"note,omitempty"`
}

// ScanILink resolves the three addresses the iLink bring-up agent needs.
func ScanILink(path string) (*ILinkOffsets, error) {
	out := &ILinkOffsets{Binary: path, Product: productFromBinary(path)}
	data, err := os.ReadFile(path)
	if err != nil {
		return out, err
	}
	img, err := MapImage(path)
	if err != nil {
		return out, err
	}
	funcs := pdataFunctions(data, img)
	if len(funcs) == 0 {
		out.Note = "no .pdata function table"
		return out, nil
	}

	gate, err := ScanEncryptGate(path)
	if err != nil {
		return out, err
	}
	if !gate.Found {
		out.Note = "encrypt gate not found: " + gate.Note
		return out, nil
	}
	var gateRVA uint32
	if _, err := fmt.Sscanf(gate.PatchRVA, "0x%x", &gateRVA); err != nil {
		out.Note = "unparsable gate rva " + gate.PatchRVA
		return out, nil
	}
	if owner, ok := pdataOwning(funcs, gateRVA); ok {
		gateRVA = owner[0]
	}
	out.GateRVA = formatRVA(gateRVA)

	// EnsureILinkService is the first direct call in the gate function: the gate
	// runs the cfg check, then immediately asks the process-wide service to come
	// up before doing anything else. Resolving it from that call is exact, while
	// looking for the function that names the mojo interface picks up unrelated
	// registration helpers.
	ensureRVA, ok := firstCallIn(data, img, gateRVA)
	if !ok {
		out.Note = "no direct call in the gate function"
		return out, nil
	}
	out.EnsureRVA = formatRVA(ensureRVA)
	if off, ok := img.RVAToOffset(ensureRVA); ok && int(off)+16 <= len(data) {
		out.EnsureBytes = hexBytes(data[off : off+16])
	}

	emitRVA, _, ok := ownerOfStringRef(data, img, funcs, "StartILinkLaunchApplet")
	if !ok {
		out.Note = "no xref to StartILinkLaunchApplet"
		return out, nil
	}
	out.EmitRVA = formatRVA(emitRVA)
	if off, ok := img.RVAToOffset(emitRVA); ok && int(off)+16 <= len(data) {
		out.EmitBytes = hexBytes(data[off : off+16])
	}

	// The emit function must call the gate; that adjacency is what makes the
	// pair meaningful, so verify it instead of trusting the string alone.
	if !callsTarget(data, img, emitRVA, gateRVA) {
		out.Note = fmt.Sprintf("%s does not call the gate at %s", out.EmitRVA, out.GateRVA)
		return out, nil
	}
	out.Found = true
	return out, nil
}

// ownerOfStringRef finds s in the image and returns the function that
// references it. Many strings are referenced from several places, so the
// smallest owning function is taken: the wrapper that only logs is usually the
// outermost one, and the work happens in the tightest scope around the literal.
func ownerOfStringRef(data []byte, img ImageMap, funcs [][2]uint32, s string) (uint32, uint32, bool) {
	off := bytes.Index(data, []byte(s))
	if off < 0 {
		return 0, 0, false
	}
	target, ok := img.OffsetToRVA(uint32(off))
	if !ok {
		return 0, 0, false
	}
	refs := ripRelativeRefs(data, img)
	best := [2]uint32{}
	site := uint32(0)
	found := false
	for insnRVA, refTarget := range refs {
		if refTarget != target {
			continue
		}
		owner, ok := pdataOwning(funcs, insnRVA)
		if !ok {
			continue
		}
		if !found || owner[1]-owner[0] < best[1]-best[0] {
			best = owner
			site = insnRVA
			found = true
		}
	}
	return best[0], site, found
}

// firstCallIn returns the target of the first direct call inside the function
// at fnRVA. Only the leading window is scanned: the gate function opens with the
// cfg check and then calls EnsureILinkService, so the first call is the one that
// matters, and scanning further would start picking up unrelated callees.
func firstCallIn(data []byte, img ImageMap, fnRVA uint32) (uint32, bool) {
	start, ok := img.RVAToOffset(fnRVA)
	if !ok {
		return 0, false
	}
	end := start + 0x80
	if int(end) > len(data) {
		end = uint32(len(data))
	}
	for pos := start; pos+5 <= end; pos++ {
		if data[pos] != 0xE8 {
			continue
		}
		rel := int32(binary.LittleEndian.Uint32(data[pos+1 : pos+5]))
		return fnRVA + (pos - start) + 5 + uint32(rel), true
	}
	return 0, false
}

// callsTarget reports whether the function at fnRVA contains a direct call to
// targetRVA.
func callsTarget(data []byte, img ImageMap, fnRVA, targetRVA uint32) bool {
	start, ok := img.RVAToOffset(fnRVA)
	if !ok {
		return false
	}
	end := start + 0x2000
	if int(end) > len(data) {
		end = uint32(len(data))
	}
	for pos := start; pos+5 <= end; pos++ {
		if data[pos] != 0xE8 {
			continue
		}
		rel := int32(binary.LittleEndian.Uint32(data[pos+1 : pos+5]))
		insnRVA := fnRVA + (pos - start)
		if insnRVA+5+uint32(rel) == targetRVA {
			return true
		}
	}
	return false
}

// ilinkAgentJS is the embedded bring-up agent. The Go side fills in the three
// addresses and the shim path.
//
//go:embed ilink.js
var ilinkAgentJS string

// ILinkAgent renders the bring-up agent for one runtime. An empty app id leaves
// the placeholder at the caller's default, which is why the caller is expected
// to pass one.
func ILinkAgent(offsets *ILinkOffsets, shimPath, appID string) string {
	if offsets == nil || !offsets.Found {
		return ""
	}
	var ensure, emit uint32
	if _, err := fmt.Sscanf(offsets.EnsureRVA, "0x%x", &ensure); err != nil {
		return ""
	}
	if _, err := fmt.Sscanf(offsets.EmitRVA, "0x%x", &emit); err != nil {
		return ""
	}
	shimDir := ""
	if i := strings.LastIndex(shimPath, `\`); i > 0 {
		shimDir = shimPath[:i]
	}
	// Each placeholder is replaced with an already-quoted JavaScript literal, so
	// the agent source must not wrap them in quotes of its own. A quoted
	// placeholder that receives a quoted literal produces ""value"" and Frida
	// rejects the whole script with a syntax error.
	return strings.NewReplacer(
		"__ENSURE__", fmt.Sprintf("%d", ensure),
		"__EMIT__", fmt.Sprintf("%d", emit),
		"__SHIM__", jsString(shimPath),
		"__SHIMDIR__", jsString(shimDir),
		"__APPID__", jsString(appID),
		"__OPTS__", jsString("{}"),
	).Replace(ilinkAgentJS)
}

// jsString quotes a Windows path for use inside the agent source. Frida sees the
// script text, so backslashes need escaping twice: once for JavaScript, and the
// resulting literal must not be re-escaped by NewReplacer.
func jsString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		default:
			b.WriteRune(r)
		}
	}
	b.WriteByte('"')
	return b.String()
}
