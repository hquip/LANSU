//go:build darwin && cgo

package wxhostmac

import (
	"path/filepath"
	"testing"
)

func TestLoadRealFramework(t *testing.T) {
	rts := Discover()
	if len(rts) == 0 {
		t.Skip("no macOS WMPF runtime on this machine")
	}
	if err := VerifyPublisher(rts[0].FrameworkPath); err != nil {
		t.Fatal(err)
	}
	result := LoadFramework(rts[0].FrameworkPath)
	if !result.Loaded || !result.GetBrowsingService || result.Error != "" {
		t.Fatalf("LoadFramework: %+v", result)
	}
}

func TestLoadMissingFramework(t *testing.T) {
	result := LoadFramework(filepath.Join(t.TempDir(), "missing"))
	if result.Loaded || result.GetBrowsingService || result.Error == "" {
		t.Fatalf("LoadFramework: %+v", result)
	}
}
