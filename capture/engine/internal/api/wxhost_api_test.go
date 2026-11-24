//go:build windows

package api

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"

	"lansu/captureengine/internal/wxhost"
)

// TestWxhostEnvironmentWithoutRuntime covers the "nothing installed" path: the
// endpoint must still answer 200 with a usable note rather than failing, because
// the first thing an operator does is ask whether the machine can host.
func TestWxhostEnvironmentWithoutRuntime(t *testing.T) {
	t.Setenv("CAPX_WMPF_ROOT", t.TempDir())
	t.Setenv("CAPX_WMPF_RUNTIME", "")
	t.Setenv("CAPX_WMPF_NO_AUTODETECT", "1")
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	s.wxhostEnvironment(w, httptest.NewRequest("GET", "/api/wxhost/environment", nil))
	if w.Code != 200 {
		t.Fatalf("status = %d, body = %s", w.Code, w.Body.String())
	}
	var env wxhost.Environment
	if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if env.CanLaunch {
		t.Errorf("can_launch must be false with no runtime, got %+v", env)
	}
	if env.Note == "" {
		t.Errorf("note must explain the failure")
	}
}

// TestWxhostNotWired verifies every endpoint refuses cleanly when the manager is
// absent instead of panicking on a nil dereference.
func TestWxhostNotWired(t *testing.T) {
	s := &Server{}
	cases := []struct {
		name string
		call func(w *httptest.ResponseRecorder)
	}{
		{"launch", func(w *httptest.ResponseRecorder) {
			s.wxhostLaunch(w, httptest.NewRequest("POST", "/api/wxhost/launch", strings.NewReader(`{}`)))
		}},
		{"instances", func(w *httptest.ResponseRecorder) {
			s.wxhostList(w, httptest.NewRequest("GET", "/api/wxhost/instances", nil))
		}},
		{"status", func(w *httptest.ResponseRecorder) {
			s.wxhostStatus(w, httptest.NewRequest("GET", "/api/wxhost/status?id=x", nil))
		}},
		{"stop", func(w *httptest.ResponseRecorder) {
			s.wxhostStop(w, httptest.NewRequest("POST", "/api/wxhost/stop", strings.NewReader(`{"id":"x"}`)))
		}},
		{"stop-all", func(w *httptest.ResponseRecorder) {
			s.wxhostStopAll(w, httptest.NewRequest("POST", "/api/wxhost/stop-all", nil))
		}},
		{"reap", func(w *httptest.ResponseRecorder) {
			s.wxhostReap(w, httptest.NewRequest("POST", "/api/wxhost/reap", nil))
		}},
		{"channels", func(w *httptest.ResponseRecorder) {
			s.wxhostChannels(w, httptest.NewRequest("GET", "/api/wxhost/channels?id=x", nil))
		}},
		{"frames", func(w *httptest.ResponseRecorder) {
			s.wxhostFrames(w, httptest.NewRequest("GET", "/api/wxhost/frames?id=x", nil))
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			tc.call(w)
			if w.Code != 501 {
				t.Fatalf("status = %d, want 501", w.Code)
			}
		})
	}
}

// TestWxhostLaunchRejectsMissingRuntime makes sure a launch request that cannot
// resolve a runtime reports the reason instead of starting something arbitrary.
func TestWxhostLaunchRejectsMissingRuntime(t *testing.T) {
	t.Setenv("CAPX_WMPF_ROOT", t.TempDir())
	t.Setenv("CAPX_WMPF_RUNTIME", "")
	t.Setenv("CAPX_WMPF_NO_AUTODETECT", "1")
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	s.wxhostLaunch(w, httptest.NewRequest("POST", "/api/wxhost/launch", strings.NewReader(`{"id":"a"}`)))
	if w.Code == 200 {
		t.Fatalf("launch unexpectedly succeeded: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "error") {
		t.Fatalf("missing error body: %s", w.Body.String())
	}
}

// TestWxhostLaunchRejectsInRuntimeLoader pins the guard for the one mistake that
// silently produces a useless process: pointing --flue-runtime-dir at the
// loader's own directory makes the inner copy refuse to load itself.
func TestWxhostLaunchRejectsInRuntimeLoader(t *testing.T) {
	root := t.TempDir()
	rt := root + `\runtime`
	if err := mkdirAll(rt); err != nil {
		t.Fatal(err)
	}
	// A fake flue.dll is enough: validation only checks that it exists.
	if err := writeFile(rt+`\flue.dll`, []byte("MZ")); err != nil {
		t.Fatal(err)
	}
	if err := writeFile(rt+`\WeChatAppEx.exe`, []byte("MZ")); err != nil {
		t.Fatal(err)
	}
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	body := `{"id":"b","loader":"` + escapeJSON(rt+`\WeChatAppEx.exe`) + `","runtime_dir":"` + escapeJSON(rt) + `"}`
	s.wxhostLaunch(w, httptest.NewRequest("POST", "/api/wxhost/launch", strings.NewReader(body)))
	if w.Code != 409 {
		t.Fatalf("status = %d, want 409; body = %s", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "refuses") {
		t.Fatalf("error should explain the self-referencing loader: %s", w.Body.String())
	}
}

// TestWxhostStatusUnknownID returns 404 rather than an empty object so callers
// can distinguish "gone" from "just started".
func TestWxhostStatusUnknownID(t *testing.T) {
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	s.wxhostStatus(w, httptest.NewRequest("GET", "/api/wxhost/status?id=nope", nil))
	if w.Code != 404 {
		t.Fatalf("status = %d, want 404", w.Code)
	}
}

// TestWxhostStatusRequiresID keeps the handler from silently answering about an
// arbitrary instance when the caller forgot the id.
func TestWxhostStatusRequiresID(t *testing.T) {
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	s.wxhostStatus(w, httptest.NewRequest("GET", "/api/wxhost/status", nil))
	if w.Code != 400 {
		t.Fatalf("status = %d, want 400", w.Code)
	}
}

// TestWxhostReapEmptyIsNoop documents that reaping an empty registry is fine: the
// endpoint is polled by tooling and must never error on a quiet system.
func TestWxhostReapEmptyIsNoop(t *testing.T) {
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	s.wxhostReap(w, httptest.NewRequest("POST", "/api/wxhost/reap", nil))
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), `"reaped":0`) {
		t.Fatalf("body = %s", w.Body.String())
	}
}

// TestWxhostPortsReportsBridgeExpectation records the contract that WMPF itself
// never listens on 9421: the endpoint must say so, because "no listener" is the
// normal state, not a fault.
func TestWxhostPortsReportsBridgeExpectation(t *testing.T) {
	t.Setenv("CAPX_WMPF_ROOT", t.TempDir())
	t.Setenv("CAPX_WMPF_RUNTIME", "")
	t.Setenv("CAPX_WMPF_NO_AUTODETECT", "1")
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	s.wxhostPorts(w, httptest.NewRequest("GET", "/api/wxhost/ports", nil))
	if w.Code != 200 {
		t.Fatalf("status = %d", w.Code)
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatalf("decode: %v", err)
	}
	if out["debug_port"] != float64(9421) {
		t.Fatalf("debug_port = %v", out["debug_port"])
	}
}

func escapeJSON(s string) string {
	b, _ := json.Marshal(s)
	return strings.Trim(string(b), `"`)
}

// TestWxhostFramesRequiresAnID mirrors the channels guard: the reader walks the
// whole handle table, so an id-less request has nothing to walk and must not
// start one.
func TestWxhostFramesRequiresAnID(t *testing.T) {
	t.Setenv("CAPX_WMPF_ROOT", t.TempDir())
	t.Setenv("CAPX_WMPF_RUNTIME", "")
	t.Setenv("CAPX_WMPF_NO_AUTODETECT", "1")
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	s.wxhostFrames(w, httptest.NewRequest("GET", "/api/wxhost/frames", nil))
	if w.Code != 400 {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	if !strings.Contains(w.Body.String(), "id required") {
		t.Fatalf("body = %s", w.Body.String())
	}
}

// TestWxhostFramesRejectsAnUnknownInstance keeps a typo from reading as an
// instance with nothing to say.
func TestWxhostFramesRejectsAnUnknownInstance(t *testing.T) {
	t.Setenv("CAPX_WMPF_ROOT", t.TempDir())
	t.Setenv("CAPX_WMPF_RUNTIME", "")
	t.Setenv("CAPX_WMPF_NO_AUTODETECT", "1")
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	s.wxhostFrames(w, httptest.NewRequest("GET", "/api/wxhost/frames?id=ghost", nil))
	if w.Code != 409 {
		t.Fatalf("status = %d, want 409", w.Code)
	}
	if !strings.Contains(w.Body.String(), "ghost") {
		t.Fatalf("body must name the missing instance: %s", w.Body.String())
	}
}

// TestWxhostChannelsRequiresAnID keeps the endpoint from scanning the whole
// machine on a typo: without an id there is no process tree to scan, and the
// handle-table walk is the most expensive thing this package does.
func TestWxhostChannelsRequiresAnID(t *testing.T) {
	t.Setenv("CAPX_WMPF_ROOT", t.TempDir())
	t.Setenv("CAPX_WMPF_RUNTIME", "")
	t.Setenv("CAPX_WMPF_NO_AUTODETECT", "1")
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	s.wxhostChannels(w, httptest.NewRequest("GET", "/api/wxhost/channels", nil))
	if w.Code != 400 {
		t.Fatalf("status = %d, want 400", w.Code)
	}
	if !strings.Contains(w.Body.String(), "id required") {
		t.Fatalf("body = %s", w.Body.String())
	}
}

// TestWxhostChannelsRejectsAnUnknownInstance is the other half of the guard: an
// id that names nothing must say so rather than return an empty channel list,
// which would read as "this instance has no channels".
func TestWxhostChannelsRejectsAnUnknownInstance(t *testing.T) {
	t.Setenv("CAPX_WMPF_ROOT", t.TempDir())
	t.Setenv("CAPX_WMPF_RUNTIME", "")
	t.Setenv("CAPX_WMPF_NO_AUTODETECT", "1")
	s := &Server{wxhost: wxhost.NewManager(nil)}
	w := httptest.NewRecorder()
	s.wxhostChannels(w, httptest.NewRequest("GET", "/api/wxhost/channels?id=ghost", nil))
	if w.Code != 409 {
		t.Fatalf("status = %d, want 409", w.Code)
	}
	if !strings.Contains(w.Body.String(), "ghost") {
		t.Fatalf("body must name the missing instance: %s", w.Body.String())
	}
}
