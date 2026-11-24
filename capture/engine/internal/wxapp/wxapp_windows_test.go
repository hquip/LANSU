//go:build windows

package wxapp

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"lansu/captureengine/internal/wxhost"
)

type fakeHosts struct {
	instances []wxhost.InstanceStatus
	launched  string
	opts      wxhost.Options
	stopped   string
	launchErr error
}

func (f *fakeHosts) Launch(id string, opts wxhost.Options) (wxhost.Status, error) {
	if f.launchErr != nil {
		return wxhost.Status{}, f.launchErr
	}
	f.launched = id
	f.opts = opts
	if id == "" {
		// wxhost names an unnamed instance itself, exactly like this.
		id = "inst0"
	}
	status := wxhost.Status{PID: 4242, Running: true, Verdict: "browser_init", ChildCount: 2}
	f.instances = append(f.instances, wxhost.InstanceStatus{ID: id, Status: status})
	return status, nil
}
func (f *fakeHosts) List() []wxhost.InstanceStatus { return f.instances }
func (f *fakeHosts) Get(id string) (wxhost.InstanceStatus, bool) {
	for _, instance := range f.instances {
		if instance.ID == id {
			return instance, true
		}
	}
	return wxhost.InstanceStatus{}, false
}
func (f *fakeHosts) Stop(id string) error { f.stopped = id; return nil }
func (f *fakeHosts) StopAll()             {}

type fakeCDP struct {
	connected bool
	started   bool
	calls     []string
	params    []map[string]any
	replies   map[string]string
	err       error
}

func (f *fakeCDP) Connected() bool { return f.connected }
func (f *fakeCDP) Start() (map[string]any, error) {
	f.started = true
	return map[string]any{"running": true}, nil
}
func (f *fakeCDP) Call(method string, params any, timeout time.Duration) (json.RawMessage, error) {
	f.calls = append(f.calls, method)
	if f.err != nil {
		return nil, f.err
	}
	body, ok := params.(map[string]any)
	if ok {
		f.params = append(f.params, body)
	} else {
		f.params = append(f.params, nil)
	}
	if reply, ok := f.replies[method]; ok {
		return json.RawMessage(reply), nil
	}
	return json.RawMessage(`{}`), nil
}

func runtimeFixture() wxhost.Runtime {
	return wxhost.Runtime{Root: `D:\wmpf_portable`, RuntimeDir: `D:\wmpf_portable\runtime`, Product: "xwechat_2026T7_2.5.7"}
}

func TestEnvironmentNamesTheSelfHostedRuntime(t *testing.T) {
	hosts := &fakeHosts{}
	manager := NewManager(hosts, &fakeCDP{}, runtimeFixture(), nil)
	env := manager.Environment()
	if env.Mode != Mode {
		t.Fatalf("mode = %q", env.Mode)
	}
	if env.RuntimeDir == "" || env.Product != "xwechat_2026T7_2.5.7" {
		t.Fatalf("environment lost the runtime: %+v", env)
	}
	if strings.Contains(env.Note, "沙箱独立用户") {
		t.Fatalf("note still describes the retired sandbox: %q", env.Note)
	}
	if !strings.Contains(env.Note, "自研") {
		t.Fatalf("note should describe the self-hosted host: %q", env.Note)
	}
}

func TestEnvironmentReportsMissingRuntime(t *testing.T) {
	manager := NewManager(&fakeHosts{}, &fakeCDP{}, wxhost.Runtime{}, nil)
	env := manager.Environment()
	if env.Available || manager.Available() {
		t.Fatal("manager must be unavailable without a runtime directory")
	}
	if !strings.Contains(env.Note, "CAPX_WMPF_ROOT") {
		t.Fatalf("note should say how to point at a runtime: %q", env.Note)
	}
}

func TestEnvironmentReportsUnwiredHosts(t *testing.T) {
	manager := NewManager(nil, nil, runtimeFixture(), nil)
	if manager.Available() {
		t.Fatal("manager must be unavailable without a host engine")
	}
	env := manager.Environment()
	if !strings.Contains(env.Note, "未接线") {
		t.Fatalf("note should name the missing wiring: %q", env.Note)
	}
}

func TestNilManagerIsSafe(t *testing.T) {
	var manager *Manager
	if manager.Available() {
		t.Fatal("nil manager reported available")
	}
	if env := manager.Environment(); env.Available || env.Mode != Mode {
		t.Fatalf("nil environment: %+v", env)
	}
	if _, err := manager.Windows(); err == nil {
		t.Fatal("nil manager listed windows")
	}
}

func TestLaunchStartsAnInstanceAndTheBridge(t *testing.T) {
	hosts := &fakeHosts{}
	cdp := &fakeCDP{}
	manager := NewManager(hosts, cdp, runtimeFixture(), nil)
	status, err := manager.Launch("slot1")
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	if hosts.launched != "slot1" || status.PID != 4242 {
		t.Fatalf("wrong launch: %q %+v", hosts.launched, status)
	}
	if hosts.opts.RuntimeDir != `D:\wmpf_portable\runtime` {
		t.Fatalf("launch options did not carry the runtime: %+v", hosts.opts)
	}
	if !cdp.started {
		t.Fatal("launch must start the CDP bridge")
	}
}

func TestLaunchRequiresRuntime(t *testing.T) {
	manager := NewManager(&fakeHosts{}, &fakeCDP{}, wxhost.Runtime{}, nil)
	if _, err := manager.Launch("slot1"); err == nil || !strings.Contains(err.Error(), "运行时") {
		t.Fatalf("launch without runtime: %v", err)
	}
}

// An unnamed launch has to settle even though the caller never learns the id:
// wxhost assigns "instN" itself, so the settle loop must resolve the id from the
// pid it got back.
func TestUnnamedLaunchStillSettles(t *testing.T) {
	hosts := &fakeHosts{}
	manager := NewManager(hosts, &fakeCDP{}, runtimeFixture(), nil)
	status, err := manager.Launch("")
	if err != nil {
		t.Fatalf("launch: %v", err)
	}
	if status.Verdict != "browser_init" || status.PID != 4242 {
		t.Fatalf("unnamed launch did not settle: %+v", status)
	}
	if len(hosts.instances) != 1 || hosts.instances[0].ID != "inst0" {
		t.Fatalf("unexpected instances: %+v", hosts.instances)
	}
}

func TestWindowsReflectInstancesAndConnection(t *testing.T) {
	hosts := &fakeHosts{instances: []wxhost.InstanceStatus{
		{ID: "b", Status: wxhost.Status{PID: 2, Running: true, Verdict: "browser_init"}},
		{ID: "a", Status: wxhost.Status{PID: 1, Running: true, Verdict: "booted"}},
	}}
	cdp := &fakeCDP{}
	manager := NewManager(hosts, cdp, runtimeFixture(), nil)
	windows, err := manager.Windows()
	if err != nil {
		t.Fatalf("windows: %v", err)
	}
	if len(windows) != 2 || windows[0].ID != "a" || windows[1].ID != "b" {
		t.Fatalf("windows not sorted by id: %+v", windows)
	}
	if windows[0].Connected {
		t.Fatal("window claimed a CDP connection the bridge does not have")
	}
	if windows[0].Class != "WMPFHost" || windows[0].Kind != "miniapp" {
		t.Fatalf("window identity: %+v", windows[0])
	}
	if !windows[0].Foreground || windows[0].Minimized {
		t.Fatal("self-hosted instances have no desktop window state to report")
	}
	cdp.connected = true
	windows, _ = manager.Windows()
	if !windows[0].Connected || !strings.Contains(windows[0].Title, "小程序") {
		t.Fatalf("connected window: %+v", windows[0])
	}
}

func TestOperationsRequireAConnectedRenderer(t *testing.T) {
	manager := NewManager(&fakeHosts{}, &fakeCDP{}, runtimeFixture(), nil)
	if _, err := manager.Screenshot("slot1"); err == nil || !strings.Contains(err.Error(), "CDP") {
		t.Fatalf("screenshot without CDP: %v", err)
	}
	if err := manager.Tap("slot1", 1, 1, 10, 10); err == nil || !strings.Contains(err.Error(), "CDP") {
		t.Fatalf("tap without CDP: %v", err)
	}
	if err := manager.Input("slot1", "a"); err == nil || !strings.Contains(err.Error(), "CDP") {
		t.Fatalf("input without CDP: %v", err)
	}
	if err := manager.Key("slot1", "ESC"); err == nil || !strings.Contains(err.Error(), "CDP") {
		t.Fatalf("key without CDP: %v", err)
	}
	if err := manager.Scroll("slot1", -100); err == nil || !strings.Contains(err.Error(), "CDP") {
		t.Fatalf("scroll without CDP: %v", err)
	}
}

func TestCoordinateValidationRunsBeforeTheBridge(t *testing.T) {
	cdp := &fakeCDP{connected: true}
	manager := NewManager(&fakeHosts{}, cdp, runtimeFixture(), nil)
	for _, tc := range []struct{ x, y, w, h int }{
		{-1, 0, 100, 100}, {0, -1, 100, 100}, {0, 0, 0, 100}, {0, 0, 100, 0},
		{0, 0, 9000, 100}, {0, 0, 100, 9000}, {100, 0, 100, 100}, {0, 100, 100, 100},
	} {
		if err := manager.Tap("slot1", tc.x, tc.y, tc.w, tc.h); err == nil {
			t.Fatalf("invalid tap accepted: %+v", tc)
		}
	}
	if len(cdp.calls) != 0 {
		t.Fatalf("bridge called for invalid coordinates: %v", cdp.calls)
	}
}

func TestTapSendsBothMouseEvents(t *testing.T) {
	cdp := &fakeCDP{connected: true, replies: map[string]string{
		"Page.getLayoutMetrics": `{"cssLayoutViewport":{"clientWidth":375,"clientHeight":812}}`,
		"Page.captureScreenshot": `{"data":"iVBORw0KGgo="}`,
	}}
	manager := NewManager(&fakeHosts{}, cdp, runtimeFixture(), nil)
	if err := manager.Tap("slot1", 10, 20, 375, 812); err != nil {
		t.Fatalf("tap: %v", err)
	}
	if len(cdp.calls) != 2 || cdp.calls[0] != "Input.dispatchMouseEvent" || cdp.calls[1] != "Input.dispatchMouseEvent" {
		t.Fatalf("calls = %v", cdp.calls)
	}
	if cdp.params[0]["type"] != "mousePressed" || cdp.params[1]["type"] != "mouseReleased" {
		t.Fatalf("press/release order: %v", cdp.params)
	}
}

func TestTapRejectsStaleScreenshotSize(t *testing.T) {
	cdp := &fakeCDP{connected: true, replies: map[string]string{
		"Page.getLayoutMetrics": `{"cssLayoutViewport":{"clientWidth":375,"clientHeight":812}}`,
	}}
	manager := NewManager(&fakeHosts{}, cdp, runtimeFixture(), nil)
	if _, err := manager.Screenshot("slot1"); err == nil {
		// the fixture returns "{}" for captureScreenshot, so an empty body is
		// expected; the layout is still recorded before the call.
	}
	if err := manager.Tap("slot1", 10, 20, 300, 600); err == nil || !strings.Contains(err.Error(), "尺寸已变化") {
		t.Fatalf("stale size accepted: %v", err)
	}
}

func TestScreenshotDecodesBase64(t *testing.T) {
	cdp := &fakeCDP{connected: true, replies: map[string]string{
		"Page.getLayoutMetrics":  `{"layoutViewport":{"clientWidth":375,"clientHeight":812}}`,
		"Page.captureScreenshot": `{"data":"iVBORw0KGgo="}`,
	}}
	manager := NewManager(&fakeHosts{}, cdp, runtimeFixture(), nil)
	png, err := manager.Screenshot("slot1")
	if err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	if len(png) != 8 || string(png[:4]) != "\x89PNG" {
		t.Fatalf("decoded %d bytes: %q", len(png), png)
	}
}

func TestScreenshotRejectsEmptyBody(t *testing.T) {
	cdp := &fakeCDP{connected: true, replies: map[string]string{
		"Page.getLayoutMetrics":  `{"layoutViewport":{"clientWidth":375,"clientHeight":812}}`,
		"Page.captureScreenshot": `{"data":""}`,
	}}
	manager := NewManager(&fakeHosts{}, cdp, runtimeFixture(), nil)
	if _, err := manager.Screenshot("slot1"); err == nil || !strings.Contains(err.Error(), "未返回画面") {
		t.Fatalf("empty body accepted: %v", err)
	}
}

func TestInputValidation(t *testing.T) {
	cdp := &fakeCDP{connected: true}
	manager := NewManager(&fakeHosts{}, cdp, runtimeFixture(), nil)
	if err := manager.Input("slot1", ""); err == nil || !strings.Contains(err.Error(), "为空") {
		t.Fatalf("empty input: %v", err)
	}
	if err := manager.Input("slot1", "a\nb"); err == nil || !strings.Contains(err.Error(), "换行") {
		t.Fatalf("newline input: %v", err)
	}
	if err := manager.Input("slot1", strings.Repeat("字", 2001)); err == nil || !strings.Contains(err.Error(), "2000") {
		t.Fatalf("oversized input: %v", err)
	}
	if err := manager.Input("slot1", "你好"); err != nil {
		t.Fatalf("valid input: %v", err)
	}
	if len(cdp.calls) != 1 || cdp.calls[0] != "Input.insertText" {
		t.Fatalf("calls = %v", cdp.calls)
	}
}

func TestKeyNamesAndDispatch(t *testing.T) {
	cdp := &fakeCDP{connected: true}
	manager := NewManager(&fakeHosts{}, cdp, runtimeFixture(), nil)
	if err := manager.Key("slot1", "NOPE"); err == nil || !strings.Contains(err.Error(), "不支持的按键") {
		t.Fatalf("unknown key: %v", err)
	}
	if err := manager.Key("slot1", "ctrl_a"); err != nil {
		t.Fatalf("case-insensitive key: %v", err)
	}
	if len(cdp.calls) != 2 || cdp.calls[0] != "Input.dispatchKeyEvent" {
		t.Fatalf("calls = %v", cdp.calls)
	}
	if cdp.params[0]["type"] != "keyDown" || cdp.params[1]["type"] != "keyUp" {
		t.Fatalf("down/up order: %v", cdp.params)
	}
	if cdp.params[0]["modifiers"] != 2 {
		t.Fatalf("ctrl modifier missing: %v", cdp.params[0])
	}
}

func TestKeysIsSortedAndStable(t *testing.T) {
	list := Keys()
	if len(list) < 11 {
		t.Fatalf("keys = %v", list)
	}
	for i := 1; i < len(list); i++ {
		if list[i-1] > list[i] {
			t.Fatalf("keys not sorted: %v", list)
		}
	}
	if _, ok := lookupKey("ESC"); !ok {
		t.Fatal("ESC missing from the key table")
	}
}

func TestScrollValidationAndDirection(t *testing.T) {
	cdp := &fakeCDP{connected: true}
	manager := NewManager(&fakeHosts{}, cdp, runtimeFixture(), nil)
	for _, delta := range []int{0, -1201, 1201} {
		if err := manager.Scroll("slot1", delta); err == nil || !strings.Contains(err.Error(), "delta") {
			t.Fatalf("invalid delta %d: %v", delta, err)
		}
	}
	if err := manager.Scroll("slot1", 360); err != nil {
		t.Fatalf("scroll: %v", err)
	}
	if cdp.params[0]["deltaY"] != -360 {
		t.Fatalf("scroll direction: %v", cdp.params[0])
	}
}

func TestStopClearsTheCachedLayout(t *testing.T) {
	hosts := &fakeHosts{instances: []wxhost.InstanceStatus{{ID: "slot1", Status: wxhost.Status{PID: 1, Running: true}}}}
	cdp := &fakeCDP{connected: true, replies: map[string]string{
		"Page.getLayoutMetrics":  `{"layoutViewport":{"clientWidth":375,"clientHeight":812}}`,
		"Page.captureScreenshot": `{"data":"iVBORw0KGgo="}`,
	}}
	manager := NewManager(hosts, cdp, runtimeFixture(), nil)
	if _, err := manager.Screenshot("slot1"); err != nil {
		t.Fatalf("screenshot: %v", err)
	}
	windows, _ := manager.Windows()
	if windows[0].Width != 375 || windows[0].Height != 812 {
		t.Fatalf("layout not cached: %+v", windows[0])
	}
	if err := manager.Stop("slot1"); err != nil {
		t.Fatalf("stop: %v", err)
	}
	if hosts.stopped != "slot1" {
		t.Fatalf("hosts.Stop not called: %q", hosts.stopped)
	}
	windows, _ = manager.Windows()
	if len(windows) != 1 || windows[0].Width != 0 {
		t.Fatalf("layout survived stop: %+v", windows)
	}
}

func TestBridgeErrorsAreSurfaced(t *testing.T) {
	cdp := &fakeCDP{connected: true, err: errors.New("CDP 超时")}
	manager := NewManager(&fakeHosts{}, cdp, runtimeFixture(), nil)
	if _, err := manager.Screenshot("slot1"); err == nil || !strings.Contains(err.Error(), "CDP 超时") {
		t.Fatalf("bridge error swallowed: %v", err)
	}
}
