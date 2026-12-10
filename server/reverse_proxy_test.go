package server

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestReverseProxyManagerEndToEndAndSecurityGuards(t *testing.T) {
	if _, err := exec.LookPath("python3"); err != nil {
		if _, err2 := exec.LookPath("python"); err2 != nil {
			t.Skip("python runtime unavailable")
		}
	}

	// Upstream expects base64-encoded body + X-Signed: ok and replies base64-encoded JSON.
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Signed") != "ok" {
			http.Error(w, "missing signature", http.StatusForbidden)
			return
		}
		wireBody, _ := io.ReadAll(r.Body)
		plain, err := base64.StdEncoding.DecodeString(string(wireBody))
		if err != nil {
			http.Error(w, "bad ciphertext", http.StatusBadRequest)
			return
		}
		respPlain := `{"echo":` + string(plain) + `,"path":"` + r.URL.Path + `"}`
		w.Header().Set("Content-Type", "text/plain")
		_, _ = w.Write([]byte(base64.StdEncoding.EncodeToString([]byte(respPlain))))
	}))
	defer upstream.Close()

	taskDir := t.TempDir()
	intentDir := filepath.Join(taskDir, "i1")
	if err := os.MkdirAll(intentDir, 0o755); err != nil {
		t.Fatal(err)
	}
	adapterPath := filepath.Join(intentDir, "adapter.py")
	adapterCode := `import base64, json, sys
req = json.load(sys.stdin)
raw = base64.b64decode(req.get("body_b64", ""))
headers = dict(req.get("headers") or {})
if req.get("phase") == "request":
    headers["X-Signed"] = "ok"
    enc = base64.b64encode(raw).decode()
    print(json.dumps({"headers": headers, "body": enc}))
else:
    dec = base64.b64decode(raw)
    headers["Content-Type"] = "application/json"
    print(json.dumps({"headers": headers, "body_b64": base64.b64encode(dec).decode()}))
`
	if err := os.WriteFile(adapterPath, []byte(adapterCode), 0o600); err != nil {
		t.Fatal(err)
	}

	mgr := newReverseProxyManager()
	defer mgr.Close()

	// Path traversal outside taskDir must be rejected.
	outside := filepath.Join(t.TempDir(), "evil.py")
	_ = os.WriteFile(outside, []byte("print('{}')"), 0o600)
	if _, err := mgr.Start(42, taskDir, outside, upstream.URL, "bad", "", ""); err == nil {
		t.Fatal("expected path traversal outside taskDir to be rejected")
	}

	info, err := mgr.Start(42, taskDir, "i1/adapter.py", upstream.URL+"/api/v1", "test crypto", "", "")
	if err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	if !strings.HasPrefix(info.ListenURL, "http://127.0.0.1:") {
		t.Fatalf("unexpected listen_url: %s", info.ListenURL)
	}

	// Re-starting same (task, script, origin) reuses existing proxy without spawning a second one.
	info2, err := mgr.Start(42, taskDir, "i1/adapter.py", upstream.URL+"/other", "test crypto", "", "")
	if err != nil {
		t.Fatalf("Start reuse failed: %v", err)
	}
	if info2.ID != info.ID {
		t.Fatalf("expected proxy reuse (%s), got new id %s", info.ID, info2.ID)
	}

	// Send plaintext JSON to loopback reverse proxy -> receive decrypted JSON from upstream.
	resp, err := http.Post(info.ListenURL+"/api/order", "application/json", bytes.NewBufferString(`{"id":7}`))
	if err != nil {
		t.Fatalf("plaintext POST failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("unexpected status %d: %s", resp.StatusCode, string(body))
	}
	if resp.Header.Get("X-Lansu-Reverse-Proxy") != info.ID {
		t.Fatalf("missing X-Lansu-Reverse-Proxy header: %q", resp.Header.Get("X-Lansu-Reverse-Proxy"))
	}
	want := `{"echo":{"id":7},"path":"/api/order"}`
	if string(body) != want {
		t.Fatalf("decrypted response = %q, want %q", string(body), want)
	}

	// List reflects request count; StopTask tears down cleanly.
	listed := mgr.List(42)
	if len(listed) != 1 || listed[0].RequestCount != 1 {
		t.Fatalf("unexpected list state: %+v", listed)
	}
	if stopped := mgr.StopTask(42); stopped != 1 {
		t.Fatalf("expected 1 stopped proxy, got %d", stopped)
	}
	if len(mgr.List(42)) != 0 {
		t.Fatal("expected empty proxy list after StopTask")
	}
}
