//go:build windows

package wxhost

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)
// TestScanEncryptGateFindsRealBranch pins the scanner against the runtime this
// machine actually has. The gate is the only hard block between the standalone
// host and a real applet launch, so its location must be reproducible.
func TestScanEncryptGateFindsRealBranch(t *testing.T) {
	runtimes := Discover()
	if len(runtimes) == 0 {
		t.Skip("no WMPF runtime on this machine")
	}
	rt := runtimes[0]
	rep, err := ScanEncryptGate(filepath.Join(rt.RuntimeDir, "flue.dll"))
	if err != nil {
		t.Fatalf("scan: %v", err)
	}
	t.Logf("found=%v candidates=%d message=%s patch=%s accept=%s short=%v note=%q",
		rep.Found, rep.Candidates, rep.MessageRVA, rep.PatchRVA, rep.AcceptRVA, rep.ShortJumpOK, rep.Note)
	if !rep.Found {
		t.Fatalf("encrypt gate not found in %s", rt.RuntimeDir)
	}
	if !rep.ShortJumpOK {
		t.Fatalf("gate found but a short jump cannot reach the accept path")
	}
	if rep.MessageRVA == "" {
		t.Fatalf("gate found but the rejection message string was not located")
	}
	if rep.PatchOffset == 0 {
		t.Fatalf("gate found but no file offset was reported")
	}
}

// TestMapImageSectionsRoundTrips checks the RVA/offset translation the scanner
// depends on: every section's raw start must map back to its RVA.
func TestMapImageSectionsRoundTrips(t *testing.T) {
	if len(Discover()) == 0 {
		t.Skip("no WMPF runtime on this machine")
	}
	rt := Discover()[0]
	path := filepath.Join(rt.RuntimeDir, "flue.dll")
	img, err := MapImage(path)
	if err != nil {
		t.Fatalf("map image: %v", err)
	}
	if len(img.Sections) < 5 {
		t.Fatalf("expected several sections, got %d", len(img.Sections))
	}
	if img.ImageBase == 0 {
		t.Fatalf("image base not read")
	}
	for _, s := range img.Sections {
		if s.RawSize == 0 {
			continue
		}
		rva, ok := img.OffsetToRVA(s.RawOffset)
		if !ok {
			t.Fatalf("section %s raw offset 0x%x does not map to an RVA", s.Name, s.RawOffset)
		}
		if rva != s.RVA {
			t.Fatalf("section %s round-trip mismatch: got 0x%x want 0x%x", s.Name, rva, s.RVA)
		}
		off, ok := img.RVAToOffset(s.RVA)
		if !ok || off != s.RawOffset {
			t.Fatalf("section %s reverse mismatch: off=0x%x ok=%v want 0x%x", s.Name, off, ok, s.RawOffset)
		}
	}
}

// TestMapImageRejectsNonPE keeps the parser honest about garbage input.
func TestMapImageRejectsNonPE(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notpe.bin")
	if err := os.WriteFile(path, []byte("hello world, definitely not a PE file"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := MapImage(path); err == nil {
		t.Fatalf("expected an error for a non-PE file")
	}
}

// TestEncryptAgentMatchesScanner pins the agent's two byte patterns to the ones
// the Go scanner verifies, so the offline analysis and the runtime patch cannot
// drift apart.
func TestEncryptAgentMatchesScanner(t *testing.T) {
	js := EncryptAgent()
	if js == "" {
		t.Fatalf("encrypt agent is empty")
	}
	for _, want := range []string{"80 7F 37 00 0F 84", "F6 47 10 04", "rpc.exports", "Memory.patchCode"} {
		if !strings.Contains(js, want) {
			t.Fatalf("encrypt agent lost %q", want)
		}
	}
}
