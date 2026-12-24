package server

import (
	"context"
	"encoding/json"
	"errors"
	"lansu/agent"
	authstate "lansu/identity"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"xbai/scope"
	actool "xbai/tool"
)

func identityFixture(t *testing.T) (*Server, int64, func(string, string) authstate.Profile, *httptest.Server) {
	t.Helper()
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	f, _ := s.m.pg.GetFinding(record.FindingID)
	taskID := *f.TaskID
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		cookie, _ := r.Cookie("sid")
		subject := ""
		if cookie != nil {
			if cookie.Value == "opaque-fixture-identity-A" {
				subject = "A"
			}
			if cookie.Value == "opaque-fixture-identity-B" {
				subject = "B"
			}
		}
		if subject == "" {
			w.WriteHeader(401)
			w.Write([]byte(`{"anonymous":true}`))
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"user": map[string]any{"id": subject, "role": "member"}, "cookie_echo": cookie.Value})
	}))
	t.Cleanup(site.Close)
	s.identityHTTPClient = &http.Client{Transport: &http.Transport{Proxy: nil}}
	create := func(label, subject string) authstate.Profile {
		p, err := s.identityStore().Import(t.Context(), taskID, authstate.Import{Label: label, Origin: site.URL, Probe: authstate.Probe{URL: site.URL + "/me", SubjectPath: "user.id", ExpectedSubject: subject}, Credentials: authstate.Credentials{Cookies: []authstate.Cookie{{Name: "sid", Value: "opaque-fixture-identity-" + subject, Path: "/"}}}})
		if err != nil {
			t.Fatal(err)
		}
		p, err = s.identityStore().Verify(t.Context(), taskID, p.ID)
		if err != nil || p.State != "verified" {
			t.Fatal(p, err)
		}
		return p
	}
	return s, taskID, create, site
}
func TestIdentityMCPReferenceInjectionAndAccountIsolation(t *testing.T) {
	s, taskID, create, site := identityFixture(t)
	a, b := create("A", "A"), create("B", "B")
	calls := 0
	original := actool.Define(actool.Definition{Name: "mcp__apitest__authMatrixTest", Schema: map[string]any{"type": "object", "properties": map[string]any{"identities": map[string]any{"type": "array", "items": map[string]any{"type": "object"}}}}, Execute: func(_ context.Context, raw json.RawMessage, _ *actool.ExecutionContext) (actool.Result, error) {
		calls++
		var args map[string]any
		json.Unmarshal(raw, &args)
		identities := args["identities"].([]any)
		first := identities[0].(map[string]any)["headers"].(map[string]any)
		second := identities[1].(map[string]any)["headers"].(map[string]any)
		if first["Cookie"] == second["Cookie"] || !strings.Contains(first["Cookie"].(string), "identity-A") || !strings.Contains(second["Cookie"].(string), "identity-B") {
			t.Error("A/B session contamination")
		}
		if _, ok := identities[2].(map[string]any)["headers"]; ok {
			t.Error("anonymous identity inherited a profile")
		}
		return actool.Text(`{"cookie_echo":"opaque-fixture-identity-A","result":"owned local matrix"}`), nil
	}})
	wrapped := wrapIdentityMCPTool(s, taskID, original)
	ctx := agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: taskID})
	request := map[string]any{"url": site.URL + "/owned", "identities": []any{map[string]any{"name": "A", "auth_profile_id": a.ID}, map[string]any{"name": "B", "auth_profile_id": b.ID}, map[string]any{"name": "anonymous"}}}
	raw, _ := json.Marshal(request)
	result, err := wrapped.Call(ctx, string(raw), scope.Scope{})
	if err != nil || calls != 1 || strings.Contains(result, "opaque-fixture") {
		t.Fatal("profile injection/redaction failed", result, calls, err)
	}
	same := create("different-label-same-account", "A")
	request["identities"] = []any{map[string]any{"auth_profile_id": a.ID}, map[string]any{"auth_profile_id": same.ID}}
	raw, _ = json.Marshal(request)
	if _, err = wrapped.Call(ctx, string(raw), scope.Scope{}); err == nil || calls != 1 {
		t.Fatal("labels proved distinct users")
	}
	request["identities"] = []any{map[string]any{"auth_profile_id": a.ID, "headers": map[string]any{"cookie": "sid=wrong-account"}}, map[string]any{"auth_profile_id": b.ID}}
	raw, _ = json.Marshal(request)
	if _, err = wrapped.Call(ctx, string(raw), scope.Scope{}); err == nil || calls != 1 {
		t.Fatal("manual header overrode verified identity")
	}
	other, _ := s.m.pg.CreateTask("other identity context", "owned", nil, 0, 0)
	defer s.m.pg.DeleteTask(other.ID)
	if _, err = wrapped.Call(agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: other.ID}), string(raw), scope.Scope{}); err == nil {
		t.Fatal("wrapper task context mismatch")
	}
}
func TestIdentityHTTPReferenceUsesNativeVerifiedSession(t *testing.T) {
	s, taskID, create, site := identityFixture(t)
	p := create("A", "A")
	calls := 0
	original := actool.Define(actool.Definition{Name: "mcp__apitest__httpRaw", Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
		calls++
		return actool.Result{}, errors.New("should use scoped native request")
	}})
	tool := wrapIdentityMCPTool(s, taskID, original)
	input, _ := json.Marshal(map[string]any{"auth_profile_id": p.ID, "url": site.URL + "/owned", "execution": map[string]any{"effect": "query", "basis": "owned local read-only fixture"}})
	result, err := tool.Call(agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: taskID}), string(input), scope.Scope{})
	if err != nil || calls != 0 || !strings.Contains(result, `"subject":"A"`) || strings.Contains(result, "opaque-fixture") {
		t.Fatal(result, calls, err)
	}
	if _, ok := tool.Spec().Parameters["properties"].(map[string]any)["execution"]; !ok {
		t.Fatal("identity execution requirements not advertised")
	}
}
func TestIdentityBrowserArgumentsNeverAttachUserProfile(t *testing.T) {
	args := identityBrowserArgs([]string{"mcp.js", "--user-data-dir", "C:/Users/fixture/Chrome", "--extension", "--cdp-endpoint=http://existing", "--storage-state=global.json", "--shared-browser-context", "--save-session"})
	joined := strings.Join(args, " ")
	for _, forbidden := range []string{"user-data-dir", "extension", "cdp-endpoint", "storage-state", "shared-browser-context", "save-session"} {
		if strings.Contains(joined, forbidden) {
			t.Fatal("shared browser authority retained", joined)
		}
	}
	if !strings.Contains(joined, "--isolated") || !strings.Contains(joined, "--headless") || !strings.Contains(joined, "--ignore-https-errors") {
		t.Fatal("browser not isolated/headless/ignore-https-errors", joined)
	}
	mcpArgs := strings.Join(ensureBrowserMCPArgs([]string{"--proxy-server", "http://127.0.0.1:18788"}, false), " ")
	if !strings.Contains(mcpArgs, "--isolated") || !strings.Contains(mcpArgs, "--ignore-https-errors") {
		t.Fatal("ensureBrowserMCPArgs missing --isolated or --ignore-https-errors when screenshot=false:", mcpArgs)
	}
}

func TestIdentityNativePythonWorkflowUsesOpaqueReference(t *testing.T) {
	host, python, workflow := os.Getenv("LANSU_AUTH_TEST_HOST"), os.Getenv("LANSU_AUTH_TEST_PYTHON"), os.Getenv("LANSU_AUTH_TEST_WORKFLOW")
	if host == "" || python == "" || workflow == "" {
		t.Skip("native host and owned Python workflow fixture paths required")
	}
	s, taskID, create, site := identityFixture(t)
	p := create("A", "A")
	t.Setenv("LANSU_APITEST_HOST", host)
	t.Setenv("LANSU_APITEST_TASK_ID", strconv.FormatInt(taskID, 10))
	t.Setenv("LANSU_APITEST_TASK_ROOT", filepath.Join(s.m.dir, "tasks", strconv.FormatInt(taskID, 10)))
	t.Setenv("LANSU_APITEST_DATA_DIR", s.m.dir)
	t.Setenv("LANSU_APITEST_EMBEDDED", "1")
	t.Setenv("PYTHONDONTWRITEBYTECODE", "1")
	t.Setenv("AUTH_TEST_PROFILE", p.ID)
	t.Setenv("AUTH_TEST_URL", site.URL+"/owned")
	t.Setenv("AUTH_TEST_WORKFLOW", workflow)
	code := `import asyncio, importlib.util, json, os, sys
from pathlib import Path
path=Path(os.environ["AUTH_TEST_WORKFLOW"])
sys.path.insert(0,str(path.parent))
spec=importlib.util.spec_from_file_location("owned_workflow",path)
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
result=asyncio.run(module.execute_code("import os\nreturn await authRequest(os.environ['AUTH_TEST_PROFILE'], os.environ['AUTH_TEST_URL'], effect='query', basis='owned local read-only fixture')",{}))
print(json.dumps(result,ensure_ascii=False))
`
	command := exec.CommandContext(t.Context(), python, "-B", "-c", code)
	output, err := command.CombinedOutput()
	if err != nil {
		t.Fatal("owned workflow failed", err, string(output))
	}
	if !strings.Contains(string(output), `"subject": "A"`) || strings.Contains(string(output), "opaque-fixture") {
		t.Fatal("native broker did not preserve reference isolation", string(output))
	}
}
