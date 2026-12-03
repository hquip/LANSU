package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"lansu/captureengine/internal/wxapp"
	"lansu/captureengine/internal/wxhost"
)

type appFixture struct {
	available bool
	calls     int
	target    string
	id        string
	stopped   string
	devtools  uint16
	windowsFn func() []wxapp.Window
}

func TestValidateLinkedWeChatWindowRejectsOtherTaskAndAmbiguousPID(t *testing.T) {
	windows := []wxapp.Window{
		{ID: "mine", PID: 42, Running: true},
		{ID: "other", PID: 84, Running: true},
	}
	s := &Server{wxdesk: &appFixture{windowsFn: func() []wxapp.Window { return windows }}}
	if err := s.ValidateLinkedWXWindow("mine", []uint32{42}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LinkedWXQAStep(context.Background(), "other", []uint32{42}, "screenshot", nil); err == nil {
		t.Fatal("another task's window was accepted")
	}
	windows[1].PID = 42
	if err := s.ValidateLinkedWXWindow("mine", []uint32{42}); err == nil {
		t.Fatal("ambiguous process attribution was accepted")
	}
}

func (f *appFixture) Available() bool { return f.available }
func (f *appFixture) Environment() wxapp.Environment {
	return wxapp.Environment{Mode: wxapp.Mode, Available: f.available, Note: "fixture"}
}
func (f *appFixture) Windows() ([]wxapp.Window, error) {
	f.calls++
	if f.windowsFn != nil {
		return f.windowsFn(), nil
	}
	return []wxapp.Window{{ID: "boot0", Title: "自研宿主 boot0", Running: true}}, nil
}
func (f *appFixture) Launch(id string) (wxhost.Status, error) {
	f.calls++
	f.id = id
	return wxhost.Status{PID: 4242, Running: true, Verdict: "browser_init"}, nil
}
func (f *appFixture) Stop(id string) error { f.calls++; f.stopped = id; return nil }
func (f *appFixture) Screenshot(id string) ([]byte, error) {
	f.calls++
	f.target = id
	return []byte("\x89PNG\r\n\x1a\nfixture"), nil
}
func (f *appFixture) Tap(id string, x, y, width, height int) error {
	f.calls++
	f.target = id
	return nil
}
func (f *appFixture) Input(id, value string) error      { f.calls++; f.target = id; return nil }
func (f *appFixture) Key(id, key string) error          { f.calls++; f.target = id; return nil }
func (f *appFixture) Scroll(id string, delta int) error { f.calls++; f.target = id; return nil }
func (f *appFixture) DevtoolsPort() uint16              { return f.devtools }

func TestLaunchRequestAcceptsEmptyBody(t *testing.T) {
	fake := &appFixture{available: true}
	server := &Server{wxdesk: fake}
	w := httptest.NewRecorder()
	server.wxdeskLaunch(w, httptest.NewRequest("POST", "/api/wxdesk/launch", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"launched":true`) {
		t.Fatalf("launch without body: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	server.wxdeskLaunch(w, httptest.NewRequest("POST", "/api/wxdesk/launch", strings.NewReader(`{"window_id":"slot1"}`)))
	if w.Code != http.StatusOK || fake.id != "slot1" {
		t.Fatalf("launch with id: %d id=%q", w.Code, fake.id)
	}
}

func TestUnavailableSurfaceDoesNotOperateBackend(t *testing.T) {
	fake := &appFixture{}
	s := &Server{wxdesk: fake}
	for _, handler := range []http.HandlerFunc{s.wxdeskWindows, s.wxdeskScreenshot, s.wxdeskAction} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest("GET", "/api/wxdesk/windows", nil))
		if w.Code != http.StatusConflict || fake.calls != 0 {
			t.Fatalf("unavailable surface called backend: %d %d", w.Code, fake.calls)
		}
	}
	w := httptest.NewRecorder()
	s.wxdeskEnvironment(w, httptest.NewRequest("GET", "/api/wxdesk/environment", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"available":false`) {
		t.Fatalf("environment: %s", w.Body.String())
	}
}

func TestUnwiredSurfaceReportsNotImplemented(t *testing.T) {
	s := &Server{}
	for _, handler := range []http.HandlerFunc{s.wxdeskWindows, s.wxdeskEnvironment, s.wxdeskLaunch, s.wxdeskStop, s.wxdeskScreenshot, s.wxdeskAction} {
		w := httptest.NewRecorder()
		handler(w, httptest.NewRequest("GET", "/api/wxdesk/windows", nil))
		if w.Code != http.StatusNotImplemented {
			t.Fatalf("unwired surface: %d %s", w.Code, w.Body.String())
		}
	}
}

func TestActionsRequireValidCoordinatesAndTarget(t *testing.T) {
	fake := &appFixture{available: true}
	s := &Server{wxdesk: fake}
	for _, body := range []string{"{", `{}`, `{"window_id":"boot0","x":-1,"y":0,"width":100,"height":100}`, `{"window_id":"boot0","x":10,"width":100,"height":100}`, `{"window_id":"boot0","x":100,"y":0,"width":100,"height":100}`} {
		w := httptest.NewRecorder()
		req := httptest.NewRequest("POST", "/api/wxdesk/tap", strings.NewReader(body))
		req.SetPathValue("action", "tap")
		s.wxdeskAction(w, req)
		if w.Code != http.StatusBadRequest || fake.calls != 0 {
			t.Fatalf("invalid action accepted: %d %s", w.Code, w.Body.String())
		}
	}
	w := httptest.NewRecorder()
	req := httptest.NewRequest("POST", "/api/wxdesk/tap", strings.NewReader(`{"window_id":"boot0","x":10,"y":20,"width":100,"height":200}`))
	req.SetPathValue("action", "tap")
	s.wxdeskAction(w, req)
	if w.Code != http.StatusOK || fake.target != "boot0" || fake.calls != 1 {
		t.Fatalf("wrong target: %d %+v", w.Code, fake)
	}
}

func TestImageAndRuntimeClaims(t *testing.T) {
	fake := &appFixture{available: true}
	s := &Server{wxdesk: fake}
	w := httptest.NewRecorder()
	s.wxdeskScreenshot(w, httptest.NewRequest("GET", "/api/wxdesk/screenshot?window_id=boot0", nil))
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/png" || !bytes.HasPrefix(w.Body.Bytes(), []byte("\x89PNG")) {
		t.Fatal("screenshot not returned as an image")
	}
	w = httptest.NewRecorder()
	s.wxdeskWindows(w, httptest.NewRequest("GET", "/api/wxdesk/windows", nil))
	var status map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &status)
	if status["runtime"] != wxapp.Mode {
		t.Fatalf("window discovery must name the self-hosted runtime: %v", status["runtime"])
	}
	if status["login_status"] != "cloud-session" {
		t.Fatalf("window discovery must name the credential source: %v", status["login_status"])
	}
}

// The runtime's own listener is the only port a host opens for itself, so the
// window listing has to carry it through instead of making callers scan.
func TestWindowsReportTheRuntimeDevtoolsPort(t *testing.T) {
	fake := &appFixture{available: true, devtools: 9223}
	s := &Server{wxdesk: fake}
	w := httptest.NewRecorder()
	s.wxdeskWindows(w, httptest.NewRequest("GET", "/api/wxdesk/windows", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("windows: %d %s", w.Code, w.Body.String())
	}
	var status map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &status); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got, ok := status["devtools_port"].(float64); !ok || got != 9223 {
		t.Fatalf("devtools_port missing or wrong: %v", status["devtools_port"])
	}
}

func TestStopRequiresTarget(t *testing.T) {
	fake := &appFixture{available: true}
	s := &Server{wxdesk: fake}
	w := httptest.NewRecorder()
	s.wxdeskStop(w, httptest.NewRequest("POST", "/api/wxdesk/stop", strings.NewReader(`{}`)))
	if w.Code != http.StatusBadRequest || fake.calls != 0 {
		t.Fatalf("stop without id: %d %s", w.Code, w.Body.String())
	}
	w = httptest.NewRecorder()
	s.wxdeskStop(w, httptest.NewRequest("POST", "/api/wxdesk/stop", strings.NewReader(`{"window_id":"boot0"}`)))
	if w.Code != http.StatusOK || fake.stopped != "boot0" {
		t.Fatalf("stop: %d %+v", w.Code, fake)
	}
}

func TestKeysEndpointListsSupportedKeys(t *testing.T) {
	s := &Server{}
	w := httptest.NewRecorder()
	s.wxdeskKeys(w, httptest.NewRequest("GET", "/api/wxdesk/keys", nil))
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"CTRL_A"`) || !strings.Contains(w.Body.String(), wxapp.Mode) {
		t.Fatalf("keys: %s", w.Body.String())
	}
}

// An empty pid must resolve to this daemon's own host instance, otherwise a
// bare gate call silently patches the official WeChat client instead.
func TestGateEnablePrefersTheSelfHostedInstance(t *testing.T) {
	fake := &appFixture{available: true}
	fake.windowsFn = func() []wxapp.Window {
		return []wxapp.Window{
			{ID: "old", PID: 111, Running: false},
			{ID: "live", PID: 222, Running: true},
		}
	}
	s := &Server{wxdesk: fake}
	if got := s.selfHostedHostPID(); got != 222 {
		t.Fatalf("self-hosted pid: %d", got)
	}
	if got := (&Server{}).selfHostedHostPID(); got != 0 {
		t.Fatalf("unwired server must report 0, got %d", got)
	}
}

func TestWritesUseExistingActivePolicy(t *testing.T) {
	for _, path := range []string{"/api/wxdesk/launch", "/api/wxdesk/stop", "/api/wxdesk/tap", "/api/wxdesk/input", "/api/wxdesk/show"} {
		if !isActiveOp(http.MethodPost, path) {
			t.Fatalf("unguarded surface action: %s", path)
		}
		if isActiveOp(http.MethodGet, path) {
			t.Fatalf("read classified as write: %s", path)
		}
	}
}
