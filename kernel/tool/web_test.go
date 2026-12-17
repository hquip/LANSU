package tool

import (
	"context"
	"crypto/x509"
	"encoding/json"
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

func TestSerperGoogleSearchBackend(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if r.Header.Get("X-API-KEY") != "serper-test-key" {
			t.Errorf("X-API-KEY = %q, want serper-test-key", r.Header.Get("X-API-KEY"))
		}
		var reqBody struct {
			Q   string `json:"q"`
			Num int    `json:"num"`
		}
		if err := json.NewDecoder(r.Body).Decode(&reqBody); err != nil {
			t.Errorf("decode request body: %v", err)
		}
		if reqBody.Q != "site:example.com inurl:swagger" || reqBody.Num != 10 {
			t.Errorf("unexpected serper request body: %+v", reqBody)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"organic":[{"title":"Swagger UI","link":"https://api.example.com/swagger-ui","snippet":"OpenAPI docs","date":"2026-10-01"},{"title":"Admin Docs","link":"https://docs.example.com/admin","snippet":"Internal portal"}]}`)
	}))
	defer srv.Close()

	tool := &WebTool{
		Search: true,
		Config: config.WebConfig{
			Enabled:        true,
			AllowPrivate:   true,
			SearchProvider: "serper",
			SearchEndpoint: srv.URL,
			APIKey:         "serper-test-key",
		},
	}
	out, err := tool.Call(context.Background(), `{"query":"site:example.com inurl:swagger"}`, scope.Scope{})
	if err != nil {
		t.Fatalf("serper Call failed: %v", err)
	}
	var parsed struct {
		Query   string              `json:"query"`
		Results []map[string]string `json:"results"`
	}
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("unmarshal serper output: %v (%s)", err, out)
	}
	if len(parsed.Results) != 2 {
		t.Fatalf("expected 2 results, got %d (%+v)", len(parsed.Results), parsed.Results)
	}
	if parsed.Results[0]["url"] != "https://api.example.com/swagger-ui" || parsed.Results[0]["description"] != "OpenAPI docs" || parsed.Results[0]["date"] != "2026-10-01" {
		t.Fatalf("unexpected first result: %+v", parsed.Results[0])
	}
}
