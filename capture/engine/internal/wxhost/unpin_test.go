package wxhost

import (
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// These tests use a synthetic PE image rather than the shipped flue.dll, so they
// run anywhere. The byte patterns are the ones observed in the real image; the
// scanner only looks for them, it does not need real code to do that.

func writeImage(t *testing.T, name string, text []byte) string {
	t.Helper()
	const (
		peOff   = 0x40
		optSize = 0xF0
		secOff  = peOff + 24 + optSize
		textOff = 0x400
	)
	data := make([]byte, textOff+len(text))
	data[0], data[1] = 'M', 'Z'
	binary.LittleEndian.PutUint32(data[0x3c:], peOff)
	data[peOff], data[peOff+1] = 'P', 'E'
	binary.LittleEndian.PutUint16(data[peOff+4:], 0x8664)
	binary.LittleEndian.PutUint16(data[peOff+6:], 1)
	binary.LittleEndian.PutUint16(data[peOff+20:], optSize)
	opt := peOff + 24
	binary.LittleEndian.PutUint16(data[opt:], 0x20b)
	binary.LittleEndian.PutUint64(data[opt+24:], 0x180000000)
	sec := secOff
	copy(data[sec:sec+8], ".text")
	binary.LittleEndian.PutUint32(data[sec+8:], uint32(len(text)))  // VirtualSize
	binary.LittleEndian.PutUint32(data[sec+12:], 0x1000)            // VirtualAddress
	binary.LittleEndian.PutUint32(data[sec+16:], uint32(len(text))) // SizeOfRawData
	binary.LittleEndian.PutUint32(data[sec+20:], textOff)           // PointerToRawData
	copy(data[textOff:], text)
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// unpinBody lays out the guard exactly as the shipped image has it: the cmp/je
// pair, the conditional target well past the flag store, and the prologue tail.
func unpinBody(size int, at int) []byte {
	body := make([]byte, size)
	for i := range body {
		body[i] = 0x90
	}
	copy(body[at:], []byte{
		0x48, 0x83, 0x7e, 0x68, 0x00, // cmp qword ptr [rsi+0x68], 0
		0x0f, 0x84, 0x7c, 0x01, 0x00, 0x00, // je +0x17c
		0xb3, 0x01, // mov bl, 1
		0x88, 0x5e, 0x08, // mov byte ptr [rsi+8], bl
	})
	return body
}

func TestScanUnpinFindsGuard(t *testing.T) {
	const at = 0x120
	path := writeImage(t, "flue.dll", unpinBody(0x400, at))
	p, err := ScanUnpin(path)
	if err != nil {
		t.Fatalf("ScanUnpin: %v", err)
	}
	if p.Offset != at+0x400 {
		t.Errorf("offset = 0x%x, want 0x%x", p.Offset, at+0x400)
	}
	if p.RVA != uint32(at)+0x1000 {
		t.Errorf("rva = 0x%x, want 0x%x", p.RVA, uint32(at)+0x1000)
	}
	if !strings.HasPrefix(p.Original, "48 83 7E 68 00 0F 84") {
		t.Errorf("original = %q, want the cmp/je prefix", p.Original)
	}
	if !strings.HasPrefix(p.Patched, "E9 ") {
		t.Errorf("patched = %q, want an unconditional jump", p.Patched)
	}
}

// A cmp/je pair without the flag store belongs to some other call site and must
// not be mistaken for the browser shutdown guard.
func TestScanUnpinIgnoresLookalikes(t *testing.T) {
	body := make([]byte, 0x400)
	for i := range body {
		body[i] = 0x90
	}
	copy(body[0x20:], []byte{
		0x48, 0x83, 0x7e, 0x68, 0x00,
		0x0f, 0x84, 0x10, 0x00, 0x00, 0x00,
		0x48, 0x89, 0xd9, // unrelated instructions
	})
	copy(body[0x180:], unpinBody(0x80, 0x40))
	path := writeImage(t, "flue.dll", body)
	p, err := ScanUnpin(path)
	if err != nil {
		t.Fatalf("ScanUnpin: %v", err)
	}
	if want := uint32(0x180 + 0x40 + 0x400); p.Offset != want {
		t.Errorf("offset = 0x%x, want 0x%x (the only real guard)", p.Offset, want)
	}
}

func TestScanUnpinReportsMissingGuard(t *testing.T) {
	body := make([]byte, 0x200)
	for i := range body {
		body[i] = 0x90
	}
	path := writeImage(t, "flue.dll", body)
	if _, err := ScanUnpin(path); err == nil {
		t.Fatal("ScanUnpin accepted an image with no guard")
	}
}

func TestApplyUnpinRoundTrips(t *testing.T) {
	const at = 0x120
	path := writeImage(t, "flue.dll", unpinBody(0x400, at))
	p, err := ScanUnpin(path)
	if err != nil {
		t.Fatalf("ScanUnpin: %v", err)
	}
	if err := ApplyUnpin(path, p); err != nil {
		t.Fatalf("ApplyUnpin: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got := data[p.Offset : p.Offset+11]
	if hexBytes(got) != p.Patched {
		t.Fatalf("bytes = %q, want %q", hexBytes(got), p.Patched)
	}
	// The jump has to land on the instruction the conditional je skipped to, so
	// read that displacement out of the bytes recorded before the rewrite.
	orig, err := fromHex(p.Original)
	if err != nil {
		t.Fatal(err)
	}
	rel := int32(binary.LittleEndian.Uint32(got[1:]))
	jeRel := int32(binary.LittleEndian.Uint32(orig[len(unpinGuard):]))
	want := int64(p.Offset) + int64(len(unpinGuard)+4) + int64(jeRel)
	if end := int64(p.Offset) + 5 + int64(rel); end != want {
		t.Errorf("jump lands at 0x%x, want the original je target 0x%x", end, want)
	}
	// Re-applying must fail rather than silently rewrite different bytes.
	if err := ApplyUnpin(path, p); err == nil {
		t.Error("ApplyUnpin accepted an already patched image")
	}
}

func TestStageRuntimePatchesCopyOnly(t *testing.T) {
	body := unpinBody(0x400, 0x120)
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "flue.dll"), []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	// Rebuild with a real PE so ScanUnpin can map it.
	img := writeImage(t, "flue.dll", body)
	data, err := os.ReadFile(img)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "flue.dll"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "icudtl.dat"), []byte("payload"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "runtime")
	p, err := StageRuntime(src, dst)
	if err != nil {
		t.Fatalf("StageRuntime: %v", err)
	}
	if p.Offset == 0 {
		t.Fatal("StageRuntime returned no patch")
	}
	out, err := os.ReadFile(filepath.Join(dst, "flue.dll"))
	if err != nil {
		t.Fatal(err)
	}
	if hexBytes(out[p.Offset:p.Offset+11]) != p.Patched {
		t.Error("staged flue.dll is not patched")
	}
	orig, err := os.ReadFile(filepath.Join(src, "flue.dll"))
	if err != nil {
		t.Fatal(err)
	}
	if hexBytes(orig[p.Offset:p.Offset+11]) == p.Patched {
		t.Error("source flue.dll was modified")
	}
	if _, err := os.Stat(filepath.Join(dst, "icudtl.dat")); err != nil {
		t.Errorf("companion file missing from staged tree: %v", err)
	}
}
