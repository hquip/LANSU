//go:build darwin

package wxhostmac

import (
	"os"
	"path/filepath"
	"testing"
)

func TestInspectRealRuntime(t *testing.T) {
	rts := Discover()
	if len(rts) == 0 {
		t.Skip("no macOS WMPF runtime on this machine")
	}
	surface, err := Inspect(rts[0])
	if err != nil {
		t.Fatal(err)
	}
	if !surface.HasGetBrowsingService {
		t.Error("missing GetBrowsingService")
	}
	if s := surface.Libappextld; !s.HasAppExtMain || !s.HasGetLaunchProvider || !s.HasSetBrowserSink {
		t.Errorf("missing libappextld exports: %+v", s)
	}
	if surface.MMMojoCount < 20 {
		t.Errorf("expected at least 20 MMMojo exports, got %d", surface.MMMojoCount)
	}
}

func TestInspectInvalidFramework(t *testing.T) {
	path := filepath.Join(t.TempDir(), "invalid")
	if err := os.WriteFile(path, []byte("not a Mach-O"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(Runtime{FrameworkPath: path}); err == nil {
		t.Fatal("Inspect accepted an invalid framework")
	}
}

func TestVerifyPublisherRealFramework(t *testing.T) {
	rts := Discover()
	if len(rts) == 0 {
		t.Skip("no macOS WMPF runtime on this machine")
	}
	if err := VerifyPublisher(rts[0].FrameworkPath); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyPublisherRejectsUnsignedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unsigned")
	if err := os.WriteFile(path, []byte("not a signed framework"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := VerifyPublisher(path); err == nil {
		t.Fatal("VerifyPublisher accepted an unsigned file")
	}
}
