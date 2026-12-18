package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestCORSAcceptsTauriDesktopOrigins(t *testing.T) {
	h := cors(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	for _, origin := range []string{"http://tauri.localhost", "https://tauri.localhost", "tauri://localhost"} {
		req := httptest.NewRequest(http.MethodOptions, "https://agent.bai.edu.kg/api/auth/status", nil)
		req.Host = "agent.bai.edu.kg"
		req.Header.Set("Origin", origin)
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		if rr.Code != http.StatusNoContent {
			t.Fatalf("origin %q: expected 204, got %d", origin, rr.Code)
		}
		if got := rr.Header().Get("Access-Control-Allow-Origin"); got != origin {
			t.Fatalf("origin %q: Access-Control-Allow-Origin=%q", origin, got)
		}
		if got := rr.Header().Get("Access-Control-Allow-Credentials"); got != "true" {
			t.Fatalf("origin %q: Access-Control-Allow-Credentials=%q", origin, got)
		}
	}

	// Untrusted third-party origin must still be rejected.
	req := httptest.NewRequest(http.MethodGet, "https://agent.bai.edu.kg/api/auth/status", nil)
	req.Host = "agent.bai.edu.kg"
	req.Header.Set("Origin", "https://evil.example")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if got := rr.Header().Get("Access-Control-Allow-Origin"); got != "" {
		t.Fatalf("untrusted origin must not receive ACAO, got %q", got)
	}
}

func TestVendorStaticCDNsForHost(t *testing.T) {
	got := vendorStaticCDNsForHost("console.cloud.google.com")
	if len(got) != 1 || got[0] != "www.gstatic.com" {
		t.Fatalf("expected [www.gstatic.com] for console.cloud.google.com, got %v", got)
	}
	if got := vendorStaticCDNsForHost("github.com"); len(got) != 1 || got[0] != "github.githubassets.com" {
		t.Fatalf("expected github.githubassets.com, got %v", got)
	}
	if got := vendorStaticCDNsForHost("example.org"); len(got) != 0 {
		t.Fatalf("expected nil for unrelated host, got %v", got)
	}
}
