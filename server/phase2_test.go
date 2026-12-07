package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestMaskSecret(t *testing.T) {
	if got := maskSecret(""); got != "" {
		t.Fatalf("empty mask = %q", got)
	}
	if got := maskSecret("abc"); got != "****" {
		t.Fatalf("short mask = %q", got)
	}
	if got := maskSecret("ghp_1234567890abcd"); got != "••••••••abcd" {
		t.Fatalf("long mask = %q", got)
	}
}

func TestVulnIntelErrorHint(t *testing.T) {
	if h := vulnIntelErrorHint("HTTP status 403"); !strings.Contains(h, "403") {
		t.Fatalf("unexpected 403 hint: %q", h)
	}
	if h := vulnIntelErrorHint("dial tcp: lookup services.nvd.nist.gov: no such host"); !strings.Contains(h, "DNS") {
		t.Fatalf("unexpected DNS hint: %q", h)
	}
	if h := vulnIntelErrorHint(""); h != "" {
		t.Fatalf("expected empty hint, got %q", h)
	}
}

func TestPhase2HandlersRejectWithoutPG(t *testing.T) {
	s := &Server{m: &Manager{}}
	for _, tc := range []struct {
		name string
		fn   http.HandlerFunc
	}{
		{"vulnintelStatus", s.vulnintelStatus},
		{"vulnintelSyncNow", s.vulnintelSyncNow},
		{"kbList", s.kbList},
		{"kbStats", s.kbStats},
		{"kbFacets", s.kbFacets},
		{"kbRetrievalStats", s.kbRetrievalStats},
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/test", nil)
		tc.fn(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("%s without pg: status=%d want=503", tc.name, rec.Code)
		}
	}
}
