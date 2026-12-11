package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"lansu/captureengine/internal/store"
)

func TestUIStatePersistsAcrossRestartAndSnapshots(t *testing.T) {
	t.Setenv("CAPX_AUTH", "0")
	dir := t.TempDir()
	stateFile := filepath.Join(dir, "ui_state.json")

	srv1 := New(store.New(100), nil, nil, nil, nil, nil, nil, nil, nil)
	srv1.SetUIStatePath(stateFile)
	h1 := srv1.Handler()

	// Save repeater tabs & crypto rules
	req := httptest.NewRequest(http.MethodPut, "http://127.0.0.1/api/ui/state/repeater", bytes.NewBufferString(`{"seq":2,"cur":1,"tabs":[{"id":1,"name":"登录接口","host":"example.com","req":"POST /login HTTP/1.1\r\n\r\n"}]}`))
	rec := httptest.NewRecorder()
	h1.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT repeater status=%d body=%s", rec.Code, rec.Body.String())
	}

	req = httptest.NewRequest(http.MethodPut, "http://127.0.0.1/api/ui/state", bytes.NewBufferString(`{"crypto_rules":[{"name":"aes-demo","algo":"aes-cbc"}],"prefs":{"hh_dedup":"0"}}`))
	rec = httptest.NewRecorder()
	h1.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT all status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Reject invalid key
	req = httptest.NewRequest(http.MethodPut, "http://127.0.0.1/api/ui/state", bytes.NewBufferString(`{"bad/key":{}}`))
	rec = httptest.NewRecorder()
	h1.ServeHTTP(rec, req)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid key, got %d", rec.Code)
	}

	// Simulate closing capx-desktop and reopening on a new server/port reading the same state dir.
	srv2 := New(store.New(100), nil, nil, nil, nil, nil, nil, nil, nil)
	srv2.SetUIStatePath(stateFile)
	h2 := srv2.Handler()

	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/ui/state", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET ui state after restart status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("unmarshal ui state: %v", err)
	}
	if !bytes.Contains(got["repeater"], []byte("登录接口")) {
		t.Fatalf("repeater state lost across restart: %s", string(got["repeater"]))
	}
	if !bytes.Contains(got["crypto_rules"], []byte("aes-demo")) {
		t.Fatalf("crypto_rules state lost across restart: %s", string(got["crypto_rules"]))
	}
	if !bytes.Contains(got["prefs"], []byte(`"hh_dedup":"0"`)) {
		t.Fatalf("prefs state lost across restart: %s", string(got["prefs"]))
	}

	// Export project snapshot and import into a clean third server.
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/project/export", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("export snapshot status=%d", rec.Code)
	}
	exported := rec.Body.Bytes()

	srv3 := New(store.New(100), nil, nil, nil, nil, nil, nil, nil, nil)
	srv3.SetUIStatePath(filepath.Join(t.TempDir(), "ui_state.json"))
	h3 := srv3.Handler()
	rec = httptest.NewRecorder()
	h3.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "http://127.0.0.1/api/project/import", bytes.NewReader(exported)))
	if rec.Code != http.StatusOK {
		t.Fatalf("import snapshot status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = httptest.NewRecorder()
	h3.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/ui/state", nil))
	if !bytes.Contains(rec.Body.Bytes(), []byte("登录接口")) {
		t.Fatalf("imported snapshot missing repeater ui_state: %s", rec.Body.String())
	}
}
