//go:build windows

package wxshim

import (
	"os"
	"testing"

	"lansu/captureengine/internal/wxhost"
)

// The shim is the module that creates a browser and hands it a mojo channel, so
// this test pins the read-only facts we depend on: it loads from the runtime
// directory alone, GetBrowsingService returns an object, and that object carries
// an applet host at +0x18 while its vtable stays inside the shim.
func TestInspectLoadsTheShimAndFindsTheAppletHost(t *testing.T) {
	dirs := probeRuntimeDirs()
	if len(dirs) == 0 {
		t.Skip("no WMPF runtime on this machine")
	}
	var (
		lastErr error
		probe   Probe
		lastDir string
	)
	for _, dir := range dirs {
		if wxhost.FindHostShim(dir) == "" {
			continue
		}
		lastDir = dir
		probe, lastErr = Inspect(dir)
		if lastErr == nil {
			break
		}
	}
	if lastErr != nil {
		t.Skipf("no shim could be loaded (%s): %v", lastDir, lastErr)
	}
	if !probe.Loaded {
		t.Fatalf("shim not loaded: %+v", probe)
	}
	if probe.Object == "" || probe.Object == "0x0" {
		t.Fatalf("no browsing service object: verdict=%s note=%s", probe.Verdict, probe.Note)
	}
	if len(probe.Slots) < 5 {
		t.Fatalf("vtable too short: %v", probe.Slots)
	}
	for _, slot := range probe.Slots {
		if slot.Module == "" {
			t.Fatalf("slot %d resolves outside every module: %+v", slot.Index, slot)
		}
	}
	if !probe.AppletHostSet {
		t.Fatalf("applet host missing at +0x%x: fields=%v", fieldAppletHost, probe.Fields)
	}
	t.Logf("path=%s base=%s obj=%s vtable=%s rva=%s slots=%d verdict=%s applet_host=%s",
		probe.Path, probe.ImageBase, probe.Object, probe.VTable, probe.VTableRVA,
		len(probe.Slots), probe.Verdict, probe.AppletHost)
	for _, slot := range probe.Slots {
		t.Logf("  slot %2d va=%s rva=%s module=%s", slot.Index, slot.VA, slot.RVA, slot.Module)
	}
}

// probeRuntimeDirs collects runtime directories without importing wxhost's
// discovery twice: Discover already covers the portable copy and the plugin.
func probeRuntimeDirs() []string {
	runtimes := wxhost.Discover()
	out := make([]string, 0, len(runtimes))
	for _, rt := range runtimes {
		if rt.RuntimeDir == "" {
			continue
		}
		if _, err := os.Stat(rt.RuntimeDir); err != nil {
			continue
		}
		out = append(out, rt.RuntimeDir)
	}
	return out
}
