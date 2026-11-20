package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"lansu/db"
	authstate "lansu/identity"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestIdentityRealBrowserMFAImportAndAPIReuse(t *testing.T) {
	nodePath, mcpPath := os.Getenv("LANSU_AUTH_TEST_NODE"), os.Getenv("LANSU_AUTH_TEST_MCP")
	if os.Getenv("LANSU_PG_DSN") == "" || nodePath == "" || mcpPath == "" {
		t.Skip("owned Windows browser fixture paths and isolated PostgreSQL required")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer m.Close()
	task, err := m.pg.CreateTask("owned browser auth fixture", "local MFA test only", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer m.pg.DeleteTask(task.ID)
	s := &Server{m: m, ctx: context.Background(), identityHTTPClient: &http.Client{Transport: &http.Transport{Proxy: nil}}}
	defer s.closeIdentityBrowsers()
	var original *db.MCPServer
	rows, _ := m.pg.ListMCP()
	for _, row := range rows {
		if row.Name == browserMCPName {
			copy := *row
			original = &copy
		}
	}
	args, _ := json.Marshal([]string{mcpPath, "--browser", "msedge"})
	row := &db.MCPServer{Name: browserMCPName, Transport: "stdio", Command: nodePath, Args: args, Env: json.RawMessage("{}"), Enabled: true}
	if original != nil {
		row.ID = original.ID
	}
	rowID, err := m.pg.SaveMCP(row)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if original != nil {
			m.pg.SaveMCP(original)
		} else {
			m.pg.Exec("DELETE FROM mcp_servers WHERE id=$1", rowID)
		}
	}()
	const secret = "opaque-browser-fixture-identity-A"
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			if r.Method == "POST" {
				r.ParseForm()
				if r.Form.Get("username") == "A" && r.Form.Get("password") == "private-fixture-password" && r.Form.Get("otp") == "123456" {
					http.SetCookie(w, &http.Cookie{Name: "sid", Value: secret, Path: "/", HttpOnly: true})
					http.Redirect(w, r, "/home", 302)
					return
				}
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Write([]byte(`<!doctype html><title>Owned MFA fixture</title><form method="post" action="/login"><input name="username" autocomplete="username"><input name="password" type="password"><input name="otp" autocomplete="one-time-code"><button type="submit">Login</button></form>`))
			return
		}
		cookie, _ := r.Cookie("sid")
		if cookie == nil || cookie.Value != secret {
			w.WriteHeader(401)
			w.Write([]byte(`{"anonymous":true}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"user":{"id":"A","role":"member"},"result":"owned local resource"}`))
	}))
	defer site.Close()
	p, err := s.identityStore().Import(t.Context(), task.ID, authstate.Import{Label: "browser A", Origin: site.URL, Probe: authstate.Probe{URL: site.URL + "/me", SubjectPath: "user.id", ExpectedSubject: "A"}, Credentials: authstate.Credentials{Username: "A", Password: "private-fixture-password"}})
	if err != nil {
		t.Fatal(err)
	}
	call := func(action string, extra identityBrowserInput) map[string]any {
		extra.Action = action
		extra.ProfileID = p.ID
		result, err := s.identityBrowser(t.Context(), task.ID, extra)
		if err != nil {
			t.Fatalf("%s: %v", action, err)
		}
		return result
	}
	call("open", identityBrowserInput{URL: site.URL + "/login"})
	shot := call("screenshot", identityBrowserInput{})
	png, err := base64.StdEncoding.DecodeString(shot["png"].(string))
	if err != nil || !bytes.HasPrefix(png, []byte{137, 80, 78, 71}) {
		t.Fatal("login screenshot unavailable", err)
	}
	call("fill_login", identityBrowserInput{})
	call("submit", identityBrowserInput{})
	captured := call("capture", identityBrowserInput{})
	raw, _ := json.Marshal(captured)
	if bytes.Contains(raw, []byte(secret)) {
		t.Fatal("capture returned secret")
	}
	current, _, _ := s.identityStore().Load(t.Context(), task.ID, p.ID)
	if current.State == "verified" {
		t.Fatal("missing MFA falsely proved login")
	}
	call("fill_login", identityBrowserInput{})
	call("fill", identityBrowserInput{Selector: "input[name=otp]", Value: "123456"})
	call("submit", identityBrowserInput{})
	call("capture", identityBrowserInput{})
	current, _, _ = s.identityStore().Load(t.Context(), task.ID, p.ID)
	if current.State != "verified" || current.Subject != "A" {
		t.Fatal("browser HttpOnly cookie did not verify", current)
	}
	result, err := s.identityStore().Request(t.Context(), task.ID, p.ID, "GET", site.URL+"/private", nil, nil)
	if err != nil || result.Status != 200 {
		t.Fatal("browser state not reusable by API", result, err)
	}
}
