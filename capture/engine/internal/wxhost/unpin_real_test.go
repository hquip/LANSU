package wxhost

import (
	"os"
	"strings"
	"testing"
)

// TestScanUnpinRealImage runs the scanner against a real flue.dll when one is
// named, so a runtime that moves or reshapes the guard fails loudly instead of
// silently staging a runtime that still quits after eleven seconds.
//
//	CAPX_FLUE=D:\wmpf_portable\runtime\flue.dll go test ./internal/wxhost/ -run RealImage -v
func TestScanUnpinRealImage(t *testing.T) {
	path := os.Getenv("CAPX_FLUE")
	if path == "" {
		t.Skip("set CAPX_FLUE to a real flue.dll to check the guard")
	}
	if _, err := os.Stat(path); err != nil {
		t.Skipf("CAPX_FLUE: %v", err)
	}
	p, err := ScanUnpin(path)
	if err != nil {
		t.Fatalf("ScanUnpin: %v", err)
	}
	t.Logf("guard at offset 0x%x rva 0x%x -> %s", p.Offset, p.RVA, p.Target)
	const want = "48 83 7E 68 00 0F 84"
	if !strings.HasPrefix(p.Original, want) {
		t.Errorf("original = %q, want prefix %q", p.Original, want)
	}
	if !strings.HasPrefix(p.Patched, "E9 ") {
		t.Errorf("patched = %q, want an unconditional jump", p.Patched)
	}
}
