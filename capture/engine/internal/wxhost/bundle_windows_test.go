//go:build windows

package wxhost

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeBundleFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
}

// fakePackage lays out a capx package with a bundled RadiumWMPF (no outer
// loader) and an installed WeChat plugin under APPDATA (outer loader plus a
// larger versioned build), and points discovery at both.
func fakePackage(t *testing.T) (bundled, installed string) {
	t.Helper()
	pkg := t.TempDir()
	bundled = filepath.Join(pkg, BundledRuntimeDir)
	writeBundleFile(t, filepath.Join(bundled, "host", HostShimName))
	writeBundleFile(t, filepath.Join(bundled, "runtime", "WeChatAppEx.exe"))
	writeBundleFile(t, filepath.Join(bundled, "runtime", "flue.dll"))

	appData := t.TempDir()
	installed = filepath.Join(appData, "Tencent", "xwechat", "xplugin", "plugins", "RadiumWMPF")
	writeBundleFile(t, filepath.Join(installed, "WeChatAppEx.exe"))
	writeBundleFile(t, filepath.Join(installed, "26318", "extracted", "runtime", "flue.dll"))
	if err := os.WriteFile(filepath.Join(installed, "26318", "extracted", "runtime", "big.bin"), make([]byte, 4096), 0o644); err != nil {
		t.Fatal(err)
	}

	old := executable
	executable = func() (string, error) { return filepath.Join(pkg, "capx-wxshim.exe"), nil }
	oldPortable := portableRoots
	portableRoots = nil
	t.Cleanup(func() {
		executable = old
		portableRoots = oldPortable
	})
	t.Setenv("CAPX_WMPF_ROOT", "")
	t.Setenv("CAPX_WMPF_RUNTIME", "")
	t.Setenv("CAPX_WMPF_NO_AUTODETECT", "")
	t.Setenv("APPDATA", appData)
	t.Setenv("LOCALAPPDATA", "")
	return bundled, installed
}

func TestDiscoverPrefersBundledRuntime(t *testing.T) {
	bundled, _ := fakePackage(t)

	rts := Discover()
	if len(rts) < 2 {
		t.Fatalf("Discover() = %d runtimes, want bundled and installed", len(rts))
	}
	got := rts[0]
	if !got.Bundled || got.RuntimeDir != filepath.Join(bundled, "runtime") {
		t.Fatalf("first runtime = %+v, want bundled %s", got, bundled)
	}
	if got.HostDir != filepath.Join(bundled, "host") {
		t.Fatalf("HostDir = %q", got.HostDir)
	}
	if shim := FindHostShim(got.RuntimeDir); shim != filepath.Join(bundled, "host", HostShimName) {
		t.Fatalf("FindHostShim = %q", shim)
	}
	if rts[1].Bundled {
		t.Fatalf("installed runtime marked bundled: %+v", rts[1])
	}
}

func TestExplicitRuntimeOutranksBundled(t *testing.T) {
	_, installed := fakePackage(t)
	for _, env := range []struct{ key, value string }{
		{"CAPX_WMPF_ROOT", installed},
		{"CAPX_WMPF_RUNTIME", filepath.Join(installed, "26318", "extracted", "runtime")},
	} {
		t.Run(env.key, func(t *testing.T) {
			t.Setenv(env.key, env.value)
			rts := Discover()
			if len(rts) == 0 || !rts[0].Explicit || rts[0].Bundled {
				t.Fatalf("first runtime = %+v, want the %s runtime", rts, env.key)
			}
			want := filepath.Join(installed, "26318", "extracted", "runtime")
			if rts[0].RuntimeDir != want {
				t.Fatalf("RuntimeDir = %q, want %q", rts[0].RuntimeDir, want)
			}
		})
	}
}

func TestProbeLoaderSkipsBundledRuntime(t *testing.T) {
	_, installed := fakePackage(t)
	rt, err := ProbeLoader()
	if err != nil {
		t.Fatal(err)
	}
	if rt.Bundled || rt.Loader != filepath.Join(installed, "WeChatAppEx.exe") {
		t.Fatalf("ProbeLoader() = %+v, want the installed loader", rt)
	}

	t.Setenv("APPDATA", "")
	if _, err := ProbeLoader(); err != ErrNoLoaderRuntime {
		t.Fatalf("ProbeLoader() with only the bundle = %v, want ErrNoLoaderRuntime", err)
	}
}

func TestInspectReportsLoaderRuntime(t *testing.T) {
	_, installed := fakePackage(t)
	env := Inspect(nil)
	if env.Count < 2 || env.BestRoot == "" || !strings.HasPrefix(env.BestRoot, installed) {
		t.Fatalf("Inspect() best root = %q, want the installed runtime under %s", env.BestRoot, installed)
	}
	if strings.Contains(env.Note, "loader") {
		t.Fatalf("Inspect() note = %q, want no missing-loader note", env.Note)
	}

	t.Setenv("APPDATA", "")
	env = Inspect(nil)
	if env.CanLaunch || !strings.Contains(env.Note, "loader") {
		t.Fatalf("Inspect() with only the bundle = can_launch %t, note %q", env.CanLaunch, env.Note)
	}
}

func TestBundledRootsSkippedWithoutAutodetect(t *testing.T) {
	old := executable
	executable = func() (string, error) { return filepath.Join(t.TempDir(), "capx.exe"), nil }
	t.Cleanup(func() { executable = old })
	t.Setenv("CAPX_WMPF_ROOT", "")
	t.Setenv("CAPX_WMPF_RUNTIME", "")
	t.Setenv("CAPX_WMPF_NO_AUTODETECT", "1")
	if roots := candidateRoots(); len(roots) != 0 {
		t.Fatalf("candidateRoots() = %v, want none", roots)
	}
}
