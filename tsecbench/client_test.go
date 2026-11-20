package tsecbench

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientRejectsCredentialRedirectAndRedactsRemoteErrors(t *testing.T) {
	hits := 0
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits++ }))
	defer other.Close()
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/openapi/v1/challenges" {
			http.Redirect(w, r, other.URL, 302)
			return
		}
		w.WriteHeader(500)
		fmt.Fprint(w, `{"code":"token-secret-evidence","message":"private-key and submitted flag"}`)
	}))
	defer server.Close()
	c, err := NewClient(server.URL, "private-key", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.List(context.Background()); err == nil || hits != 0 {
		t.Fatalf("redirect was followed: %v hits=%d", err, hits)
	}
	_, err = c.Submit(context.Background(), "owned", "secret-flag")
	if err == nil || strings.Contains(err.Error(), "private-key") || strings.Contains(err.Error(), "secret-flag") || strings.Contains(err.Error(), "token-secret") {
		t.Fatalf("unredacted error: %v", err)
	}
}

func TestClientValidatesListsAndDoesNotRetrySubmissions(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			fmt.Fprint(w, `[{"unique_code":"x"},{"unique_code":"x"}]`)
			return
		}
		posts++
		w.WriteHeader(409)
		fmt.Fprint(w, `{"code":"duplicate"}`)
	}))
	defer server.Close()
	c, _ := NewClient(server.URL, "test-key", nil)
	if _, err := c.List(context.Background()); err == nil {
		t.Fatal("duplicate challenge IDs accepted")
	}
	result, err := c.Submit(context.Background(), "x", "synthetic")
	if err != nil || !result.Duplicate || posts != 1 {
		t.Fatalf("duplicate handling: %+v %v posts=%d", result, err, posts)
	}
	if _, err = c.Submit(context.Background(), "x", ""); err == nil || posts != 1 {
		t.Fatal("invalid flag was sent")
	}
}

func TestClientValidatesBaseAndRequiredCredentials(t *testing.T) {
	for _, base := range []string{"file:///private", "https://user:pass@example.com", "https://example.com?token=x", "http://example.com/#x"} {
		if _, err := NewClient(base, "x", nil); err == nil {
			t.Fatalf("accepted %s", base)
		}
	}
	if _, err := NewClient("https://example.com", "", nil); err == nil {
		t.Fatal("missing token accepted")
	}
}

func TestClientDoesNotTreatAnUnconfirmedCloseAsSuccess(t *testing.T) {
	posts := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		posts++
		fmt.Fprint(w, `{"closed":false}`)
	}))
	defer server.Close()
	c, _ := NewClient(server.URL, "synthetic", nil)
	if err := c.Close(context.Background(), "owned"); err == nil || posts != 1 {
		t.Fatalf("unconfirmed close accepted or replayed: %v posts=%d", err, posts)
	}
}

func TestConfigBoundsAndMissingCredentials(t *testing.T) {
	t.Setenv("BENCHMARK_BASE_URL", "http://127.0.0.1:12345")
	t.Setenv("BENCHMARK_TOKEN", "synthetic")
	t.Setenv("TSECBENCH_PARALLEL", "4")
	if _, err := ConfigFromEnv(t.TempDir()); err == nil {
		t.Fatal("platform concurrency cap bypassed")
	}
	t.Setenv("TSECBENCH_PARALLEL", "2")
	t.Setenv("TSECBENCH_MAX_SECONDS", "0")
	if _, err := ConfigFromEnv(t.TempDir()); err == nil {
		t.Fatal("invalid duration accepted")
	}
	t.Setenv("TSECBENCH_MAX_SECONDS", "60")
	if cfg, err := ConfigFromEnv(t.TempDir()); err != nil || cfg.Parallel != 2 {
		t.Fatalf("config=%+v error=%v", cfg, err)
	}
}

func TestPlatformEndIsDistinctFromMissingCredentialsOrActiveLimit(t *testing.T) {
	ended := &APIError{Status: 409, Code: "invalid_state"}
	if !Ended(ended) || Ended(&APIError{Status: 404, Code: "task_not_found"}) || Ended(&APIError{Status: 409, Code: "invalid_state", Limit: true}) {
		t.Fatal("platform deadline confused with credentials or capacity")
	}
}
