//go:build windows

package wxhost

import (
	"os"
	"testing"
)

// The host shim, not the browser, owns the applet launch path. This test pins
// that claim to the real runtime on disk: if the shim ever stops exporting the
// process-launch helpers, the "start a browser without a mojo parent" route is
// dead and the note has to say so.
func TestInspectHostShimFindsTheLaunchPath(t *testing.T) {
	runtimes := Discover()
	if len(runtimes) == 0 {
		t.Skip("no WMPF runtime on this machine")
	}
	var shim string
	for _, rt := range runtimes {
		if found := FindHostShim(rt.RuntimeDir); found != "" {
			shim = found
			break
		}
	}
	if shim == "" {
		t.Skipf("none of the %d runtimes ships %s", len(runtimes), HostShimName)
	}
	report, err := InspectHostShim(shim)
	if err != nil {
		t.Fatalf("InspectHostShim: %v", err)
	}
	if !report.Found {
		t.Fatalf("shim reported not found: %s", shim)
	}
	if report.Functions < 1000 {
		t.Fatalf("pdata functions: %d, want a full function table", report.Functions)
	}
	if report.AppletManager == "" {
		t.Fatalf("applet manager symbol missing; missing=%v", report.Missing)
	}
	if !report.CanLaunch {
		t.Fatalf("shim cannot launch: %s (missing=%v)", report.Note, report.Missing)
	}
	t.Logf("path=%s base=%s size=%d funcs=%d version=%q build=%q manager=%s",
		report.Path, report.ImageBase, report.Size, report.Functions,
		report.Version, report.BuildTime, report.AppletManager)
	for _, sym := range report.Symbols {
		if !sym.Proven {
			continue
		}
		t.Logf("  %-26s rva=%s func=%s..%s (%s) section=%s",
			sym.Name, sym.RVA, sym.FuncStart, sym.FuncEnd, sym.FuncSize, sym.Section)
	}
	// The launcher's own precondition is the reason a bare process cannot start an
	// applet, so the report has to carry it instead of leaving it to folklore.
	gate := report.LaunchGate
	t.Logf("gate func=%s offsets=%v derefs_arg=%v verdict=%s", gate.Function, gate.RemoteOffsets, gate.DerefsArg, gate.Verdict)
	if gate.Verdict != GateNeedsRemote {
		t.Fatalf("launch gate verdict: %q (%s)", gate.Verdict, gate.Note)
	}
	if len(gate.RemoteOffsets) == 0 {
		t.Fatalf("launch gate found no remote offsets: %s", gate.Note)
	}
	if !gate.DerefsArg {
		t.Fatalf("fourth argument does not look like a movable remote: %s", gate.Note)
	}
}

// A shim that is not there must be reported as missing rather than as a broken
// image, because a portable runtime copy may legitimately omit it.
func TestFindHostShimReportsNothingWhenAbsent(t *testing.T) {
	if got := FindHostShim(""); got != "" {
		t.Fatalf("empty runtime dir resolved to %q", got)
	}
	dir := t.TempDir()
	if got := FindHostShim(dir); got != "" {
		t.Fatalf("empty temp dir resolved to %q", got)
	}
	// The plugin layout keeps the shim one level up in a "host" directory.
	if err := os.MkdirAll(dir+"/../host", 0o755); err != nil {
		t.Skipf("cannot build plugin layout: %v", err)
	}
}
