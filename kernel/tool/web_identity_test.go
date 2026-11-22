package tool

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xbai/config"
	"xbai/scope"
)

func TestWebFetchUsesConfiguredOrBrowserUserAgent(t *testing.T) {
	for _, ua := range []string{"", "Captured-UA/1.0"} {
		t.Run(ua, func(t *testing.T) {
			t.Setenv("LANSU_HTTP_USER_AGENT", ua)
			t.Setenv("ARTEX_HTTP_USER_AGENT", "")
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if ua == "" && !strings.HasPrefix(r.UserAgent(), "Mozilla/5.0 ") {
					t.Errorf("random UA missing: %q", r.UserAgent())
				} else if ua != "" && r.UserAgent() != ua {
					t.Errorf("WebFetch sent User-Agent %q, want %q", r.UserAgent(), ua)
				}
				w.Write([]byte("<html><body>fixture</body></html>"))
			}))
			defer server.Close()
			wt := &WebTool{Config: config.WebConfig{Enabled: true, AllowPrivate: true}}
			args, _ := json.Marshal(map[string]string{"url": server.URL})
			if _, err := wt.Call(context.Background(), string(args), scope.Scope{}); err != nil {
				t.Fatalf("WebFetch call: %v", err)
			}
			if calls != 1 {
				t.Fatalf("calls = %d, want 1", calls)
			}
		})
	}
}
