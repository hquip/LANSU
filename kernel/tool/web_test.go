package tool

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"xbai/config"
	"xbai/scope"
)

func TestPublicWebRequiresEnablementAndPrivateOptIn(t *testing.T) {
	var requests atomic.Int32
	s := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<h1>Reference</h1><script>HIDDEN_SCRIPT</script><p>Visible evidence</p>")
	}))
	defer s.Close()
	args := `{"url":"` + s.URL + `"}`
	tool := &WebTool{}
	if _, err := tool.Call(context.Background(), args, scope.Scope{}); err == nil {
		t.Fatal("disabled web ran")
	}
	tool.Config.Enabled = true
	if _, err := tool.Call(context.Background(), args, scope.Scope{}); err == nil || requests.Load() != 0 {
		t.Fatal("private host accessed")
	}
	tool.Config.AllowPrivate = true
	body, err := tool.Call(context.Background(), args, scope.Scope{})
	if err != nil || !strings.Contains(body, "Visible evidence") || strings.Contains(body, "HIDDEN_SCRIPT") {
		t.Fatalf("extraction %s %v", body, err)
	}
}
func TestWebCustomCAAndSearchCredentialRedirectBoundary(t *testing.T) {
	s := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<p>trusted CA fixture</p>")
	}))
	s.Config.ErrorLog = log.New(io.Discard, "", 0)
	s.StartTLS()
	defer s.Close()
	cert, err := x509.ParseCertificate(s.Certificate().Raw)
	if err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	fetch := &WebTool{Config: config.WebConfig{Enabled: true, AllowPrivate: true}}
	args := `{"url":"` + s.URL + `"}`
	if _, err := fetch.Call(context.Background(), args, scope.Scope{}); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
	fetch.Config.CACert = ca
	if _, err := fetch.Call(context.Background(), args, scope.Scope{}); err != nil {
		t.Fatal(err)
	}
	var leaked atomic.Bool
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked.Store(true) }))
	defer other.Close()
	search := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Subscription-Token") != "fixture-secret" {
			t.Error("missing service credential")
		}
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer search.Close()
	t.Setenv("XBAI_SEARCH_FIXTURE", "fixture-secret")
	query := &WebTool{Search: true, Config: config.WebConfig{Enabled: true, AllowPrivate: true, SearchProvider: "brave", SearchEndpoint: search.URL, APIKeyEnv: "XBAI_SEARCH_FIXTURE"}}
	if _, err := query.Call(context.Background(), `{"query":"reference"}`, scope.Scope{}); err == nil || leaked.Load() {
		t.Fatal("search credential could cross origins")
	}
}
