package mcp

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func TestOAuthPKCEStateAudienceAndRefresh(t *testing.T) {
	var base string
	var exchanges atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/oauth-protected-resource/mcp":
			json.NewEncoder(w).Encode(map[string]any{"resource": base + "/mcp", "authorization_servers": []string{base}})
		case "/.well-known/oauth-authorization-server":
			json.NewEncoder(w).Encode(map[string]any{"issuer": base, "authorization_endpoint": base + "/authorize", "token_endpoint": base + "/token", "code_challenge_methods_supported": []string{"S256"}})
		case "/token":
			r.ParseForm()
			if r.Form.Get("resource") != base+"/mcp" || r.Form.Get("client_id") != "client" {
				t.Error("token exchange lost resource/client binding")
			}
			if r.Form.Get("grant_type") == "authorization_code" && r.Form.Get("code_verifier") == "" {
				t.Error("missing PKCE verifier")
			}
			exchanges.Add(1)
			fmt.Fprint(w, `{"access_token":"fresh-token","token_type":"Bearer","expires_in":3600,"refresh_token":"refresh"}`)
		case "/mcp":
			if r.Header.Get("Authorization") == "" {
				w.WriteHeader(401)
				return
			}
			if r.Header.Get("Authorization") != "Bearer fresh-token" {
				t.Error("wrong access token")
			}
			fmt.Fprint(w, "ok")
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	base = srv.URL
	cfg := OAuthConfig{Resource: base + "/mcp", ClientID: "client", RedirectURL: "http://127.0.0.1:8123/callback"}
	f, e := BeginOAuth(context.Background(), cfg, nil)
	if e != nil {
		t.Fatal(e)
	}
	auth, _ := url.Parse(f.AuthorizationURL)
	if auth.Query().Get("code_challenge_method") != "S256" || auth.Query().Get("resource") != cfg.Resource {
		t.Fatal("authorization binding missing")
	}
	if _, e = FinishOAuth(context.Background(), *f, cfg.RedirectURL+"?code=code&state=bad", nil); e == nil || exchanges.Load() != 0 {
		t.Fatal("invalid state contacted token endpoint")
	}
	token, e := FinishOAuth(context.Background(), *f, cfg.RedirectURL+"?code=code&state="+f.State, nil)
	if e != nil {
		t.Fatal(e)
	}
	token.Expiry = time.Now().Add(-time.Second)
	path := filepath.Join(t.TempDir(), "token.json")
	if e = SaveOAuthFile(path, token); e != nil {
		t.Fatal(e)
	}
	transport := &OAuthTransport{Resource: cfg.Resource, ClientID: cfg.ClientID, TokenFile: path}
	req, _ := http.NewRequest("GET", cfg.Resource, nil)
	res, e := transport.RoundTrip(req)
	if e != nil {
		t.Fatal(e)
	}
	res.Body.Close()
	if exchanges.Load() != 2 {
		t.Fatal("expired token was not refreshed")
	}
	req, _ = http.NewRequest("GET", base+"/other", nil)
	if _, e = transport.RoundTrip(req); e == nil {
		t.Fatal("token sent outside audience")
	}
	var saved OAuthToken
	if e = LoadOAuthFile(path, &saved); e != nil || saved.RefreshToken != "refresh" {
		t.Fatal("refresh rotation lost")
	}
}

func TestServerEventsCommitAndRevision(t *testing.T) {
	reg := newProgressRegistry(nil)
	reg.roots = []Root{{URI: "file:///assigned"}}
	stream := "id: event-1\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/tools/list_changed\"}\n\nid: uncommitted\ndata: {"
	last := ""
	e := readServerEvents(context.Background(), strings.NewReader(stream), func(id string, raw []byte) { last = id; routePeerMessage(raw, reg, nil) })
	if e != nil || last != "event-1" || reg.toolsRevision.Load() != 1 {
		t.Fatal("unfinished event committed or notification lost")
	}
	_, reply := routePeerMessage([]byte(`{"jsonrpc":"2.0","id":"r","method":"roots/list"}`), reg, nil)
	if !strings.Contains(string(reply), "file:///assigned") {
		t.Fatal("assigned roots not returned")
	}
	_, reply = routePeerMessage([]byte(`{"jsonrpc":"2.0","id":"r","method":"sampling/createMessage"}`), reg, nil)
	if !strings.Contains(string(reply), "-32601") {
		t.Fatal("server gained model access")
	}
}
