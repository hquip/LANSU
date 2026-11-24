//go:build windows

package wxhost

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestDiscoverRealRuntime is an integration probe: it only asserts when a real
// WMPF layout exists on the machine, so it stays useful on a developer box and
// inert in CI.
func TestDiscoverRealRuntime(t *testing.T) {
	rts := Discover()
	if len(rts) == 0 {
		t.Skip("no WMPF runtime on this machine")
	}
	best := rts[0]
	t.Logf("root=%s", best.Root)
	t.Logf("loader=%s", best.Loader)
	t.Logf("runtime=%s", best.RuntimeDir)
	t.Logf("version=%q product=%q", best.Version, best.Product)
	t.Logf("portable=%v self_contained=%v flue_main=%v rva=0x%x wrapper=%v",
		best.Portable, best.SelfContained, best.HasFlueMain, best.FlueMainRVA, best.HasWrapper)
	t.Logf("files=%d total=%.1f MB", len(best.Files), float64(best.TotalBytes)/(1<<20))
	if len(best.ExternalImports) > 0 {
		t.Logf("external imports: %s", strings.Join(best.ExternalImports, ", "))
	}

	if !best.HasFlueMain {
		t.Errorf("flue.dll must export FlueMain; without it there is no standalone entry point")
	}
	if best.Loader == "" {
		t.Errorf("a runtime with no outer loader cannot be started")
	}
	if len(best.ExternalImports) > 0 {
		t.Errorf("runtime is not self-contained, unexpected imports: %v", best.ExternalImports)
	}
}

// TestExportRVAFlueMain pins the resolved entry point: the loader itself calls
// GetProcAddress("FlueMain"), so the RVA must be findable by name.
func TestExportRVAFlueMain(t *testing.T) {
	rts := Discover()
	if len(rts) == 0 {
		t.Skip("no WMPF runtime on this machine")
	}
	flue := filepath.Join(rts[0].RuntimeDir, "flue.dll")
	rva, err := ExportRVA(flue, "FlueMain")
	if err != nil {
		t.Fatalf("ExportRVA(FlueMain): %v", err)
	}
	if rva == 0 {
		t.Fatalf("FlueMain RVA is zero")
	}
	names, err := ExportNames(flue)
	if err != nil {
		t.Fatalf("ExportNames: %v", err)
	}
	found := false
	for _, n := range names {
		if n == "FlueMain" {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("FlueMain absent from the export name table (%d names)", len(names))
	}
}

// TestMarkersCalibration asserts the host's calibration markers survive in the
// installed build. A missing marker means the corresponding code path must not
// be assumed present, so this test documents the current build's shape.
func TestMarkersCalibration(t *testing.T) {
	rts := Discover()
	if len(rts) == 0 {
		t.Skip("no WMPF runtime on this machine")
	}
	rep, err := InspectMarkers(rts[0].RuntimeDir)
	if err != nil {
		t.Fatalf("InspectMarkers: %v", err)
	}
	t.Logf("product=%q compatible=%v missing=%v", rep.Product, rep.Compatible, rep.Missing)
	for _, m := range []string{"CdpCommandLaunchApplet", "applet.mojom.HostInterface", "wmpf_root_dir"} {
		if len(rep.Found[m]) == 0 {
			t.Errorf("marker %q not found in flue.dll", m)
		}
	}
	if !LaunchGatePresent(rts[0].RuntimeDir) {
		t.Logf("note: encryption gate string absent; launch may not require the patch")
	}
}

// TestLaunchWithoutMojoIsShort reproduces the control observation that makes the
// mojo channel meaningful: with no channel handle the runtime gives up almost
// immediately. It launches a real process, so it is opt-in.
func TestLaunchWithoutMojoIsShort(t *testing.T) {
	if os.Getenv("CAPX_WXHOST_LIVE") == "" {
		t.Skip("set CAPX_WXHOST_LIVE=1 to launch a real WMPF runtime")
	}
	rt, err := Probe()
	if err != nil {
		t.Skip(err)
	}
	root := t.TempDir()
	s, err := Launch(Options{
		Loader:     rt.Loader,
		RuntimeDir: rt.RuntimeDir,
		RootDir:    filepath.Join(root, "h"),
		FilesPath:  filepath.Join(root, "files"),
		NoMojo:     true,
	})
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	defer s.Stop()
	finished := s.Wait(20 * time.Second)
	if !finished {
		_ = s.Stop()
		t.Fatalf("process did not exit without a mojo channel")
	}
	st := s.Status()
	t.Logf("no-mojo launch exited code=%d children=%d rootfiles=%d verdict=%s",
		st.ExitCode, st.ChildCount, st.RootFiles, st.Verdict)
	if st.ChildCount != 0 {
		t.Logf("note: children appeared even without a channel (%v)", st.Children)
	}
}

// TestLaunchWithMojoReachesInit is the positive control: an inheritable channel
// handle is what keeps the runtime alive long enough to spawn its child tree.
func TestLaunchWithMojoReachesInit(t *testing.T) {
	if os.Getenv("CAPX_WXHOST_LIVE") == "" {
		t.Skip("set CAPX_WXHOST_LIVE=1 to launch a real WMPF runtime")
	}
	rt, err := Probe()
	if err != nil {
		t.Skip(err)
	}
	root := t.TempDir()
	s, err := Launch(Options{
		Loader:     rt.Loader,
		RuntimeDir: rt.RuntimeDir,
		RootDir:    filepath.Join(root, "h"),
		FilesPath:  filepath.Join(root, "files"),
	})
	if err != nil {
		t.Fatalf("Launch: %v", err)
	}
	defer s.Stop()

	deadline := time.Now().Add(25 * time.Second)
	var sawChildren bool
	for time.Now().Before(deadline) {
		st := s.Status()
		if st.ChildCount > 0 {
			sawChildren = true
			t.Logf("children: %v", st.Children)
			break
		}
		if !st.Running {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	if !sawChildren {
		st := s.Status()
		t.Fatalf("no child process appeared; verdict=%s exit=%d stderr=%q", st.Verdict, st.ExitCode, st.Stderr)
	}
	st := s.Status()
	if st.RootFiles == 0 {
		t.Errorf("runtime created no files under --wmpf_root_dir")
	}
	t.Logf("rootfiles=%d verdict=%s", st.RootFiles, st.Verdict)
}

// TestRootDirIsolation proves two instances never share storage: the whole point
// of --wmpf_root_dir is that state is per-instance, with no sandbox required.
func TestRootDirIsolation(t *testing.T) {
	a, err := EnsureRuntimeDir(t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	b, err := EnsureRuntimeDir(t.TempDir(), 1)
	if err != nil {
		t.Fatal(err)
	}
	if a == b {
		t.Fatalf("instance roots collide: %s", a)
	}
	if !strings.HasSuffix(a, "inst0") || !strings.HasSuffix(b, "inst1") {
		t.Fatalf("unexpected roots: %s %s", a, b)
	}
}

// TestPEImportSelfContainment checks the classification helpers against the
// runtime's own images rather than synthetic fixtures.
func TestPEImportSelfContainment(t *testing.T) {
	rts := Discover()
	if len(rts) == 0 {
		t.Skip("no WMPF runtime on this machine")
	}
	flue := filepath.Join(rts[0].RuntimeDir, "flue.dll")
	dlls, err := ImportedDLLs(flue)
	if err != nil {
		t.Fatalf("ImportedDLLs: %v", err)
	}
	if len(dlls) == 0 {
		t.Fatalf("flue.dll reported no imports")
	}
	t.Logf("flue.dll imports %d DLLs", len(dlls))
	table, err := ImportTable(flue)
	if err != nil {
		t.Fatalf("ImportTable: %v", err)
	}
	if len(table) != len(dlls) {
		t.Errorf("ImportTable returned %d DLLs, ImportedDLLs %d", len(table), len(dlls))
	}
}
