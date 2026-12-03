//go:build darwin

package wxhostmac

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveAndDiscover(t *testing.T) {
	dir := t.TempDir()
	app := filepath.Join(dir, "WeChat.app")
	appEx := filepath.Join(app, "Contents", "MacOS", "WeChatAppEx.app")
	framework := filepath.Join(appEx, "Contents", "Frameworks", "WeChatAppEx Framework.framework", "WeChatAppEx Framework")
	loader := filepath.Join(appEx, "Contents", "Frameworks", "libappextld.dylib")
	mojo := filepath.Join(app, "Contents", "Frameworks", "libmmmojo.dylib")
	for _, path := range []string{framework, loader, mojo} {
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("not a Mach-O"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	assertRuntime := func(rt Runtime) {
		t.Helper()
		if rt.AppPath != app || rt.AppExPath != appEx || rt.FrameworkPath != framework ||
			rt.Libappextld != loader || rt.Libmmmojo != mojo {
			t.Fatalf("unexpected paths: %+v", rt)
		}
		if !rt.Portable || rt.SelfContained || rt.Version != "" || rt.FrameworkVersion != "" {
			t.Fatalf("unexpected metadata for fake runtime: %+v", rt)
		}
	}

	for _, path := range []string{app, appEx, dir} {
		rt, ok := Resolve(path)
		if !ok {
			t.Fatalf("Resolve(%q) did not find the runtime", path)
		}
		assertRuntime(rt)

		t.Setenv("CAPX_WMPF_MAC_APP", path)
		rts := Discover()
		if len(rts) == 0 {
			t.Fatal("Discover did not find any runtimes")
		}
		assertRuntime(rts[0])
	}
}

func TestResolveMissing(t *testing.T) {
	for _, path := range []string{"", t.TempDir()} {
		if rt, ok := Resolve(path); ok {
			t.Fatalf("Resolve(%q) unexpectedly found %+v", path, rt)
		}
	}
}

func TestDiscoverBundledRuntime(t *testing.T) {
	dir := t.TempDir()
	bundle := filepath.Join(dir, "CapxAppletHost.app")
	override := filepath.Join(dir, "WeChat.app")
	t.Setenv("CAPX_WMPF_MAC_APP", override)
	exe := filepath.Join(bundle, "Contents", "MacOS", "capx-wxshim")
	write := func(path, contents string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(contents), 0644); err != nil {
			t.Fatal(err)
		}
	}
	const framework = "Contents/MacOS/WeChatAppEx.app/Contents/Frameworks/WeChatAppEx Framework.framework/WeChatAppEx Framework"
	write(filepath.Join(override, framework), "")
	write(filepath.Join(bundle, framework), "")
	if rts := discover(exe); len(rts) == 0 || rts[0].AppPath != override {
		t.Fatalf("missing bundled dylib should fall back to override, got %+v", rts)
	}
	mojo := filepath.Join(bundle, "Contents", "Frameworks", "libmmmojo.dylib")
	write(mojo, "")
	write(filepath.Join(bundle, "Contents", "Info.plist"), `<?xml version="1.0"?>
<plist version="1.0"><dict><key>CapxWMPFRuntimeVersion</key><string>4.1.7</string></dict></plist>`)
	rts := discover(exe)
	if len(rts) < 2 || rts[0].AppPath != bundle || rts[0].Libmmmojo != mojo ||
		rts[0].Version != "4.1.7" || rts[1].AppPath != override {
		t.Fatalf("expected versioned bundled runtime before override, got %+v", rts)
	}
	if rt, ok := Resolve(rts[0].AppExPath); !ok || rt.AppPath != bundle {
		t.Fatalf("could not resolve bundled AppEx directly: %+v", rt)
	}
}
