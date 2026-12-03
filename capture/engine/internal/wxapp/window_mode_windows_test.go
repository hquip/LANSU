//go:build windows

package wxapp

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"lansu/captureengine/internal/wxhost"
)

type fakeWindowController struct {
	mu         sync.Mutex
	applyCalls []struct {
		pids []uint32
		mode string
	}
	focusCalls  [][]uint32
	nativeCount int
	pruned      int
}

func (f *fakeWindowController) ApplyMode(rootPIDs []uint32, mode string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := append([]uint32(nil), rootPIDs...)
	f.applyCalls = append(f.applyCalls, struct {
		pids []uint32
		mode string
	}{pids: cp, mode: mode})
	return f.nativeCount
}

func (f *fakeWindowController) Focus(rootPIDs []uint32) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.focusCalls = append(f.focusCalls, append([]uint32(nil), rootPIDs...))
	return f.nativeCount
}

func (f *fakeWindowController) Count(rootPIDs []uint32) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.nativeCount
}

func (f *fakeWindowController) Prune() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pruned++
}

func TestNormalizeDisplayMode(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want string
		ok   bool
	}{
		{"", DisplayEmbedded, true},
		{"embedded", DisplayEmbedded, true},
		{"builtin", DisplayEmbedded, true},
		{"external", DisplayExternal, true},
		{"window", DisplayExternal, true},
		{"invalid-mode", "", false},
	} {
		got, err := NormalizeDisplayMode(tc.in)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("NormalizeDisplayMode(%q) = (%q, %v), want (%q, nil)", tc.in, got, err, tc.want)
		}
		if !tc.ok && err == nil {
			t.Fatalf("NormalizeDisplayMode(%q) succeeded with %q, want error", tc.in, got)
		}
	}
}

func TestDisplayModeSwitchPersistenceAndShow(t *testing.T) {
	hosts := &fakeBrokerHosts{}
	cdp := &fakeCDP{
		connected: true,
		replies: map[string]string{
			"Page.getLayoutMetrics":  `{"cssLayoutViewport":{"clientWidth":400,"clientHeight":700}}`,
			"Page.captureScreenshot": `{"data":"iVBORw0KGgo="}`,
		},
	}
	ctrl := &fakeWindowController{nativeCount: 1}
	cfgPath := filepath.Join(t.TempDir(), "wxapp.json")
	dataRoot := filepath.Join(t.TempDir(), "wmpf-root")

	mgr := NewManager(hosts, cdp, runtimeFixture(), nil)
	mgr.winCtrl = ctrl
	mgr.SetConfigPath(cfgPath)

	if got := mgr.DisplayMode(); got != DisplayEmbedded {
		t.Fatalf("default display mode = %q, want embedded", got)
	}
	if err := mgr.SetDataRoot(dataRoot); err != nil {
		t.Fatalf("SetDataRoot: %v", err)
	}

	res, err := mgr.OpenApplet(context.Background(), OpenOptions{
		AppID:       "wx141bfb9b73c970a9",
		DisplayMode: DisplayExternal,
	})
	if err != nil {
		t.Fatalf("OpenApplet: %v", err)
	}
	if res["display_mode"] != DisplayExternal {
		t.Fatalf("OpenApplet display_mode = %v, want external", res["display_mode"])
	}
	if env := mgr.Environment(); env.DisplayMode != DisplayExternal {
		t.Fatalf("Environment display_mode = %q, want external", env.DisplayMode)
	}

	// Reload from disk into a fresh manager: both root_dir and display_mode must persist.
	reloaded := NewManager(hosts, cdp, runtimeFixture(), nil)
	reloaded.winCtrl = ctrl
	reloaded.SetConfigPath(cfgPath)
	if reloaded.DisplayMode() != DisplayExternal {
		t.Fatalf("reloaded display_mode = %q, want external", reloaded.DisplayMode())
	}
	if !strings.EqualFold(reloaded.DataRoot(), dataRoot) {
		t.Fatalf("reloaded data_root = %q, want %q", reloaded.DataRoot(), dataRoot)
	}

	// Show in external mode must focus native window instead of requiring screenshot.
	showRes, err := mgr.Show("broker0")
	if err != nil {
		t.Fatalf("Show external: %v", err)
	}
	if showRes["focused"] != true || showRes["native_windows"] != 1 {
		t.Fatalf("Show external result = %+v", showRes)
	}
	ctrl.mu.Lock()
	focusCalls := len(ctrl.focusCalls)
	ctrl.mu.Unlock()
	if focusCalls == 0 {
		t.Fatal("expected Focus to be called in external mode")
	}

	// Switch back to embedded mode and verify ApplyMode + Show(embedded) uses screenshot.
	n, err := mgr.SetDisplayMode(DisplayEmbedded, "broker0")
	if err != nil || n != 1 {
		t.Fatalf("SetDisplayMode embedded: n=%d err=%v", n, err)
	}
	showEmb, err := mgr.Show("broker0")
	if err != nil || showEmb["display_mode"] != DisplayEmbedded {
		t.Fatalf("Show embedded: res=%+v err=%v", showEmb, err)
	}

	// Windows report display_mode and native_window flag.
	wins, err := mgr.Windows()
	if err != nil || len(wins) != 1 || wins[0].DisplayMode != DisplayEmbedded || !wins[0].NativeWindow {
		t.Fatalf("Windows = %+v err=%v", wins, err)
	}

	_ = mgr.Stop("broker0")
}

func TestResolveRestorePositionClampsOffscreenRect(t *testing.T) {
	work := winRect{Left: 0, Top: 0, Right: 1920, Bottom: 1040}
	// Off-screen window with no saved rect should center on work area.
	x, y := resolveRestorePosition(
		winRect{Left: -24000, Top: -24000, Right: -23570, Bottom: -23220},
		true,
		winRect{},
		false,
		work,
	)
	if x < work.Left || y < work.Top || x+430 > work.Right || y+780 > work.Bottom {
		t.Fatalf("restored position (%d,%d) outside work area %+v", x, y, work)
	}
	// Saved valid on-screen rect should be preserved.
	sx, sy := resolveRestorePosition(
		winRect{Left: -24000, Top: -24000, Right: -23570, Bottom: -23220},
		true,
		winRect{Left: 200, Top: 120, Right: 630, Bottom: 900},
		true,
		work,
	)
	if sx != 200 || sy != 120 {
		t.Fatalf("saved rect not preserved: got (%d,%d), want (200,120)", sx, sy)
	}
}

func TestDisplayModeTargetsOnlySelectedInstance(t *testing.T) {
	hosts := &fakeHosts{instances: []wxhost.InstanceStatus{
		{ID: "one", Status: wxhost.Status{PID: 100, Running: true}},
		{ID: "two", Status: wxhost.Status{PID: 200, Running: true}},
	}}
	mgr := NewManager(hosts, nil, runtimeFixture(), nil)
	ctrl := &fakeWindowController{nativeCount: 1}
	mgr.winCtrl = ctrl
	t.Cleanup(func() { _ = mgr.Stop("one"); _ = mgr.Stop("two") })
	if _, err := mgr.SetDisplayMode(DisplayExternal, "one"); err != nil {
		t.Fatal(err)
	}
	if _, err := mgr.SetDisplayMode(DisplayEmbedded, "missing"); err == nil {
		t.Fatal("accepted unknown window")
	}
	wins, err := mgr.Windows()
	if err != nil || len(wins) != 2 || wins[0].DisplayMode != DisplayExternal || wins[1].DisplayMode != DisplayEmbedded {
		t.Fatalf("Windows = %+v, err = %v", wins, err)
	}
	ctrl.mu.Lock()
	defer ctrl.mu.Unlock()
	for _, call := range ctrl.applyCalls {
		if len(call.pids) != 1 || call.pids[0] != 100 || call.mode != DisplayExternal {
			t.Fatalf("unexpected window operation: %+v", call)
		}
	}
}
