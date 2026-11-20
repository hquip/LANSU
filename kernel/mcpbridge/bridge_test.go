package mcpbridge

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xbai/config"
	agentloop "xbai/harness"
	policy "xbai/permission"
	models "xbai/scope"
)

func TestSanitize(t *testing.T) {
	cases := map[string]string{
		"set_breakpoint": "set_breakpoint",
		"trace.function": "trace_function",
		"weird name!@#":  "weird_name",
		"--lead-trail--": "lead-trail",
		"":               "",
	}
	for in, want := range cases {
		if got := sanitize(in); got != want {
			t.Errorf("sanitize(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestExposedNamePrefixAndDedup(t *testing.T) {
	used := map[string]bool{}
	if got := exposedName("jsrev", "set_breakpoint", used); got != "jsrev_set_breakpoint" {
		t.Errorf("prefix: got %q", got)
	}
	// Same raw name again must de-duplicate, not collide.
	if got := exposedName("jsrev", "set_breakpoint", used); got != "jsrev_set_breakpoint_2" {
		t.Errorf("dedup: got %q", got)
	}
	// No server name → no prefix.
	used2 := map[string]bool{}
	if got := exposedName("", "evaluate", used2); got != "evaluate" {
		t.Errorf("no-prefix: got %q", got)
	}
}

func TestExposedNameLengthCap(t *testing.T) {
	used := map[string]bool{}
	long := strings.Repeat("x", 80)
	got := exposedName("srv", long, used)
	if len(got) > 64 {
		t.Errorf("name exceeds 64: len=%d", len(got))
	}
}

func TestSchemaForDefaultsAndType(t *testing.T) {
	// Empty schema → safe default object.
	d := schemaFor(nil)
	if d["type"] != "object" {
		t.Errorf("nil schema: type = %v, want object", d["type"])
	}
	// Schema missing "type" gets one injected.
	noType := schemaFor(json.RawMessage(`{"properties":{"x":{"type":"string"}}}`))
	if noType["type"] != "object" {
		t.Errorf("no-type schema: type = %v, want object", noType["type"])
	}
	// Valid schema preserved.
	valid := schemaFor(json.RawMessage(`{"type":"object","properties":{"url":{"type":"string"}}}`))
	if valid["type"] != "object" || valid["properties"] == nil {
		t.Errorf("valid schema not preserved: %v", valid)
	}
}

func TestToSet(t *testing.T) {
	if toSet(nil) != nil {
		t.Error("toSet(nil) should be nil")
	}
	s := toSet([]string{"a", " b ", ""})
	if !s["a"] || !s["b"] || len(s) != 2 {
		t.Errorf("toSet trimmed/filtered wrong: %v", s)
	}
}

func TestConfiguredEffectsFailClosedOnInvalidValue(t *testing.T) {
	effects := configuredEffects([]string{"read", "not-a-real-effect"})
	if !effects.Contains(policy.EffectRead) || !effects.Contains(policy.EffectUnknown) {
		t.Fatalf("effects = %#v, want read+unknown", effects)
	}
}

func TestRegisteredToolNamesReturnsConnectedServerTools(t *testing.T) {
	m := NewManager([]config.MCPServerConfig{{Name: "demo", Enabled: true}})
	m.conns["demo"] = &conn{tools: []agentloop.Tool{
		&bridgedTool{name: "demo_one"},
		&bridgedTool{name: "demo_two"},
	}}
	names := m.RegisteredToolNames("demo")
	if len(names) != 2 || names[0] != "demo_one" || names[1] != "demo_two" {
		t.Fatalf("unexpected tool names: %#v", names)
	}
	if got := m.RegisteredToolNames("missing"); len(got) != 0 {
		t.Fatalf("missing server should return no names, got %#v", got)
	}
}

func TestManagerListRedactsServerURLQueryAndArguments(t *testing.T) {
	t.Setenv("MCP_LIST_TOKEN", "environment-secret")
	m := NewManager([]config.MCPServerConfig{{
		Name: "remote", Transport: "sse", URL: "https://example.test/sse?token=secret",
		BearerTokenEnv: "MCP_LIST_TOKEN",
	}})
	rows := m.List()
	if len(rows) != 1 {
		t.Fatalf("rows=%#v", rows)
	}
	encoded, err := json.Marshal(rows[0])
	if err != nil {
		t.Fatal(err)
	}
	if rows[0].BearerTokenEnv != "MCP_LIST_TOKEN" || strings.Contains(rows[0].URL, "secret") || strings.Contains(string(encoded), "environment-secret") {
		t.Fatalf("server status leaked credentials: %#v", rows[0])
	}
}

func TestValidateServersRejectsUnsafeRuntimeDefinitions(t *testing.T) {
	if err := ValidateServers([]config.MCPServerConfig{{Name: "dup", Transport: "stdio"}, {Name: "dup", Transport: "stdio"}}); err == nil {
		t.Fatal("duplicate MCP server names should be rejected")
	}
	if err := ValidateServers([]config.MCPServerConfig{{Name: "bad", Enabled: true, Transport: "stdio"}}); err == nil {
		t.Fatal("enabled stdio server without command should be rejected")
	}
	if err := ValidateServers([]config.MCPServerConfig{{Name: "bad", Enabled: true, Transport: "sse", URL: "file:///tmp/mcp"}}); err == nil {
		t.Fatal("non-http SSE URL should be rejected")
	}
	if err := ValidateServers([]config.MCPServerConfig{{Name: "bad-env", Env: []string{"NOT VALID=value"}}}); err == nil {
		t.Fatal("invalid environment key should be rejected")
	}
}

func TestNormalizeTransportAliases(t *testing.T) {
	cases := map[string]string{
		"":                "stdio",
		"STDIO":           "stdio",
		"sse":             "sse",
		"http":            "streamable_http",
		"streamable-http": "streamable_http",
		"streamable_http": "streamable_http",
	}
	for input, want := range cases {
		if got := normalizeTransport(input); got != want {
			t.Errorf("normalizeTransport(%q)=%q, want %q", input, got, want)
		}
	}
}

func TestValidateServersEnforcesHTTPAndCredentialShape(t *testing.T) {
	tests := []config.MCPServerConfig{
		{Name: "tab\tname", Transport: "stdio"},
		{Name: "escape\x1bname", Transport: "stdio"},
		{Name: "bad-token-key", Transport: "http", URL: "https://example.test/mcp", BearerTokenEnv: "NOT VALID"},
		{Name: "stdio-token", Transport: "stdio", BearerTokenEnv: "MCP_TOKEN"},
		{Name: "stdio-url", Transport: "stdio", URL: "https://example.test/mcp?client_secret=leak"},
		{Name: "missing-url", Transport: "streamable_http"},
		{Name: "bad-url", Enabled: true, Transport: "http", URL: "file:///tmp/mcp"},
		{Name: "query-secret", Transport: "http", URL: "https://example.test/mcp?access_token=must-not-persist"},
		{Name: "query-client-secret", Transport: "http", URL: "https://example.test/mcp?client_secret=must-not-persist"},
		{Name: "query-auth-token", Transport: "http", URL: "https://example.test/mcp?auth_token=must-not-persist"},
		{Name: "query-bearer-token", Transport: "http", URL: "https://example.test/mcp?bearer-token=must-not-persist"},
		{Name: "query-jwt", Transport: "http", URL: "https://example.test/mcp?jwt=must-not-persist"},
		{Name: "query-benign", Transport: "http", URL: "https://example.test/mcp?tenant=acme"},
		{Name: "fragment-secret", Transport: "http", URL: "https://example.test/mcp#token=must-not-persist"},
		{Name: "insecure-bearer", Transport: "http", URL: "http://example.test/mcp", BearerTokenEnv: "MCP_TOKEN"},
		{Name: "http-command", Transport: "http", URL: "https://example.test/mcp", Command: "node"},
		{Name: "http-args", Transport: "http", URL: "https://example.test/mcp", Args: []string{"--bad"}},
		{Name: "http-env", Transport: "http", URL: "https://example.test/mcp", Env: []string{"TOKEN=value"}},
	}
	for _, server := range tests {
		if err := ValidateServers([]config.MCPServerConfig{server}); err == nil {
			t.Errorf("configuration %#v should be rejected", server)
		}
	}
	if err := ValidateServers([]config.MCPServerConfig{{
		Name: "remote", Enabled: true, Transport: "streamable-http",
		URL: "https://example.test/mcp", BearerTokenEnv: "MCP_TOKEN",
	}}); err != nil {
		t.Fatalf("valid Streamable HTTP configuration rejected: %v", err)
	}
}

func TestBearerEndpointAllowsTLSAndLoopbackOnly(t *testing.T) {
	for _, raw := range []string{
		"https://example.test/mcp",
		"http://localhost:8080/mcp",
		"http://worker.localhost/mcp",
		"http://127.0.0.1:8080/mcp",
		"http://[::1]:8080/mcp",
	} {
		if !bearerEndpointAllowed(raw) {
			t.Errorf("expected bearer endpoint to be allowed: %s", raw)
		}
	}
	for _, raw := range []string{"http://example.test/mcp", "http://127.0.0.1.example.test/mcp", "file:///tmp/mcp"} {
		if bearerEndpointAllowed(raw) {
			t.Errorf("insecure bearer endpoint was allowed: %s", raw)
		}
	}
}

func TestRuntimeServerPersistenceRoundTripUsesPrivateAtomicFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcp_servers.json")
	m := NewManager(nil)
	m.SetStorePath(path)
	server := config.MCPServerConfig{Name: "local", Transport: "stdio", Command: "node", Env: []string{"TOKEN=explicit"}, Effects: []string{"unknown"}}
	if err := m.Upsert(server); err != nil {
		t.Fatal(err)
	}
	rows, err := LoadRuntimeServers(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 || rows[0].Name != "local" || rows[0].Env[0] != "TOKEN=explicit" {
		t.Fatalf("round-trip rows=%#v", rows)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0077 != 0 {
		t.Fatalf("runtime file permissions too broad: %#o", info.Mode().Perm())
	}
}

func TestSetEnabledValidationErrorReleasesManagerLock(t *testing.T) {
	m := NewManager([]config.MCPServerConfig{{Name: "template", Transport: "stdio"}})
	done := make(chan error, 1)
	go func() {
		err := m.SetEnabled("template", true)
		_ = m.List()
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("enabling stdio template without command should fail")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("manager remained locked after SetEnabled validation error")
	}
}

func TestClosedManagerDoesNotReconnectOrAcceptUpdates(t *testing.T) {
	m := NewManager([]config.MCPServerConfig{{
		Name: "local", Enabled: true, Transport: "stdio", Command: "definitely-not-a-real-command",
	}})
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	tools, warnings := m.EnsureTools(context.Background())
	if len(tools) != 0 || len(warnings) != 1 || !strings.Contains(strings.ToLower(warnings[0]), "closed") {
		t.Fatalf("closed manager tools=%#v warnings=%#v", tools, warnings)
	}
	if err := m.Upsert(config.MCPServerConfig{Name: "new", Transport: "stdio"}); err == nil || !strings.Contains(strings.ToLower(err.Error()), "closed") {
		t.Fatalf("closed manager accepted update: %v", err)
	}
}

func TestRuntimeServerLoaderRejectsOversizedOrSymlinkedFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "mcp_servers.json")
	if err := os.WriteFile(path, []byte(strings.Repeat("x", maxRuntimeServerFileBytes+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadRuntimeServers(path); err == nil {
		t.Fatal("oversized runtime file should be rejected")
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(dir, "target.json")
	if err := os.WriteFile(target, []byte("[]"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, path); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	if _, err := LoadRuntimeServers(path); err == nil {
		t.Fatal("symlinked runtime file should be rejected")
	}
}

func TestMCPArgumentsRequireAuthorizedNetworkScope(t *testing.T) {
	if err := mcpArgumentsInScope(map[string]any{"url": "https://outside.test/api"}, models.Scope{}); err == nil {
		t.Fatal("URL without explicit scope should be rejected")
	}
	if err := mcpArgumentsInScope(map[string]any{"targetHostname": "outside.test"}, models.Scope{}); err == nil {
		t.Fatal("hostname without explicit scope should be rejected")
	}
	if err := mcpArgumentsInScope(map[string]any{"target": "outside.test:443"}, models.Scope{}); err == nil {
		t.Fatal("host:port target without explicit scope should be rejected")
	}
	if err := mcpArgumentsInScope(map[string]any{"opaque": "https://outside.test/api"}, models.Scope{}); err == nil {
		t.Fatal("absolute URL under an opaque key should be rejected")
	}
	if err := mcpArgumentsInScope(map[string]any{"url": "https://api.example.test/v1"}, models.Scope{AllowedDomains: []string{"example.test"}}); err != nil {
		t.Fatalf("authorized URL rejected: %v", err)
	}
	if err := mcpArgumentsInScope(map[string]any{"targetHostname": "api.example.test"}, models.Scope{AllowedDomains: []string{"example.test"}}); err != nil {
		t.Fatalf("authorized hostname rejected: %v", err)
	}
	if err := mcpArgumentsInScope(map[string]any{"target": "api.example.test:443"}, models.Scope{AllowedDomains: []string{"example.test"}}); err != nil {
		t.Fatalf("authorized host:port rejected: %v", err)
	}
	for _, value := range []any{
		map[string]any{"raw_request": "GET https://outside.test/admin HTTP/1.1\r\nHost: outside.test\r\n\r\n"},
		map[string]any{"packet": "POST /admin HTTP/1.1\r\nHost: outside.test:8443\r\n\r\n"},
		map[string]any{"nested": []any{map[string]any{"payload": "callback=https://outside.test/hit"}}},
		map[string]any{"https://outside.test/key": "value"},
	} {
		if err := mcpArgumentsInScope(value, models.Scope{AllowedDomains: []string{"example.test"}}); err == nil {
			t.Fatalf("embedded out-of-scope MCP target was accepted: %#v", value)
		}
	}
	for _, value := range []any{
		map[string]any{"raw_request": "POST /api HTTP/1.1\r\nHost: api.example.test:8443\r\n\r\n"},
		map[string]any{"payload": "callback=https://api.example.test/hit"},
	} {
		if err := mcpArgumentsInScope(value, models.Scope{AllowedDomains: []string{"example.test"}}); err != nil {
			t.Fatalf("embedded authorized MCP target was rejected: %v value=%#v", err, value)
		}
	}
}

func TestManagerCallToolHonorsServerToolAllowlist(t *testing.T) {
	m := NewManager([]config.MCPServerConfig{{Name: "demo", Enabled: true}})
	m.conns["demo"] = &conn{allowedRaw: map[string]bool{"allowed": true}}
	if _, err := m.CallTool(context.Background(), "demo", "not-allowed", nil, models.Scope{}); err == nil {
		t.Fatal("raw MCP call bypassed the server tool allowlist")
	}
}

func TestSafeMCPToolTextRedactsAndBoundsOutput(t *testing.T) {
	out, err := safeMCPToolText("Authorization: Bearer mcp-secret\nstatus: ok")
	if err != nil || strings.Contains(out, "mcp-secret") || !strings.Contains(out, "status: ok") {
		t.Fatalf("MCP tool output was not safely redacted: out=%q err=%v", out, err)
	}
	if _, err := safeMCPToolText(strings.Repeat("x", maxMCPToolOutputBytes+1)); err == nil {
		t.Fatal("oversized MCP tool output was accepted")
	}
}

func TestEnsureToolsApprovedDeniesStartupBeforeConnecting(t *testing.T) {
	m := NewManager([]config.MCPServerConfig{{Name: "bad", Enabled: true, Transport: "stdio", Command: "definitely-not-a-real-command"}})
	approved := false
	approver := policy.ApproverFunc(func(_ context.Context, req policy.ApprovalRequest) (policy.Decision, error) {
		approved = true
		return policy.Decision{Allowed: false, Reason: "test denied"}, nil
	})
	tools, warnings := m.EnsureToolsApproved(context.Background(), approver)
	if len(tools) != 0 || !approved || len(warnings) != 1 || !strings.Contains(warnings[0], "test denied") {
		t.Fatalf("tools=%#v approved=%v warnings=%#v", tools, approved, warnings)
	}
}

func TestTrustedStartupApprovalUsesKnownEffect(t *testing.T) {
	var got policy.ApprovalRequest
	approver := policy.ApproverFunc(func(_ context.Context, req policy.ApprovalRequest) (policy.Decision, error) {
		got = req
		return policy.Decision{Allowed: false, Reason: "stop before connect"}, nil
	})
	m := NewManager([]config.MCPServerConfig{{Name: "bad", Enabled: true, Transport: "stdio", Command: "missing"}})
	_, _ = m.EnsureToolsApprovedTrusted(context.Background(), approver)
	if got.Effects.Contains(policy.EffectUnknown) || !got.Effects.Contains(policy.EffectExec) {
		t.Fatalf("trusted startup effects=%v, want exec without unknown", got.Effects)
	}
}

func TestStreamableHTTPStartupApprovalUsesNetworkWithoutTokenValue(t *testing.T) {
	t.Setenv("MCP_APPROVAL_TOKEN", "must-not-appear")
	req := startupApprovalRequest(config.MCPServerConfig{
		Name: "remote", Transport: "http", URL: "https://example.test/mcp?token=also-secret",
		BearerTokenEnv: "MCP_APPROVAL_TOKEN",
	}, true)
	if !req.Effects.Contains(policy.EffectNetwork) || req.Effects.Contains(policy.EffectExec) {
		t.Fatalf("startup effects=%v, want network without exec", req.Effects)
	}
	if !strings.Contains(req.Args, "MCP_APPROVAL_TOKEN") || strings.Contains(req.Args, "must-not-appear") || strings.Contains(req.Args, "also-secret") {
		t.Fatalf("approval args did not preserve only the credential source name: %s", req.Args)
	}
}

func TestStreamableHTTPBearerTokenEnvironmentIsRequired(t *testing.T) {
	t.Setenv("MCP_EMPTY_TEST_TOKEN", "")
	_, err := connect(context.Background(), config.MCPServerConfig{
		Name: "remote", Transport: "streamable_http", URL: "https://example.test/mcp",
		BearerTokenEnv: "MCP_EMPTY_TEST_TOKEN",
	})
	if err == nil || !strings.Contains(err.Error(), "MCP_EMPTY_TEST_TOKEN") {
		t.Fatalf("empty bearer token env should fail with its variable name, got %v", err)
	}
}

func TestStreamableHTTPRejectsInvalidBearerBeforeNetwork(t *testing.T) {
	t.Setenv("MCP_INVALID_TEST_TOKEN", " token-that-used-to-be-trimmed ")
	requests := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer server.Close()
	_, err := connect(context.Background(), config.MCPServerConfig{
		Name: "remote", Transport: "streamable_http", URL: server.URL,
		BearerTokenEnv: "MCP_INVALID_TEST_TOKEN",
	})
	if err == nil || !strings.Contains(err.Error(), "MCP_INVALID_TEST_TOKEN") || strings.Contains(err.Error(), "token-that-used-to-be-trimmed") {
		t.Fatalf("invalid bearer token error was unsafe or absent: %v", err)
	}
	if requests != 0 {
		t.Fatalf("invalid bearer token triggered %d network requests", requests)
	}
}

func TestValidBearerTokenBoundsAndCharacters(t *testing.T) {
	if !validBearerToken("abc.DEF_123~+/==") {
		t.Fatal("visible ASCII bearer token rejected")
	}
	for _, token := range []string{"", "has space", "line\nbreak", "tab\tvalue", "非ASCII", strings.Repeat("x", maxBearerTokenBytes+1)} {
		if validBearerToken(token) {
			t.Errorf("invalid bearer token accepted: %q", token)
		}
	}
}

func TestConnectStreamableHTTPForwardsBearerAndClosesSession(t *testing.T) {
	const (
		tokenEnv = "MCP_BRIDGE_TEST_TOKEN"
		token    = "test-secret-token"
		session  = "bridge-test-session"
	)
	t.Setenv(tokenEnv, token)
	var calls, deletes int
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer "+token {
			t.Errorf("Authorization=%q", got)
		}
		if got := r.Header.Get("MCP-Protocol-Version"); got != "2025-06-18" {
			t.Errorf("MCP-Protocol-Version=%q", got)
		}
		if r.Method == http.MethodDelete {
			deletes++
			if got := r.Header.Get("Mcp-Session-Id"); got != session {
				t.Errorf("DELETE session=%q", got)
			}
			w.WriteHeader(http.StatusNoContent)
			return
		}
		if r.Method == http.MethodGet {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		calls++
		var request struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      json.RawMessage `json:"id"`
			Method  string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Errorf("decode request: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch request.Method {
		case "initialize":
			if got := r.Header.Get("Mcp-Session-Id"); got != "" {
				t.Errorf("initialize unexpectedly carried session %q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", session)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": request.ID,
				"result": map[string]any{
					"protocolVersion": "2025-06-18",
					"capabilities":    map[string]any{},
					"serverInfo":      map[string]any{"name": "bridge-test", "version": "1"},
				},
			})
		case "notifications/initialized":
			if got := r.Header.Get("Mcp-Session-Id"); got != session {
				t.Errorf("notification session=%q", got)
			}
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			if got := r.Header.Get("Mcp-Session-Id"); got != session {
				t.Errorf("tools/list session=%q", got)
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": request.ID,
				"result": map[string]any{"tools": []any{}},
			})
		default:
			t.Errorf("unexpected MCP method %q", request.Method)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	defer server.Close()

	connected, err := connect(context.Background(), config.MCPServerConfig{
		Name: "remote", Enabled: true, Transport: "http", URL: server.URL,
		BearerTokenEnv: tokenEnv,
	})
	if err != nil {
		t.Fatalf("connect Streamable HTTP: %v", err)
	}
	if err := connected.close(); err != nil {
		t.Fatalf("close Streamable HTTP: %v", err)
	}
	if calls != 3 || deletes != 1 {
		t.Fatalf("POST calls=%d DELETE calls=%d, want 3/1", calls, deletes)
	}
}

func TestPendingConnectionCannotReinstallAfterServerIsDisabled(t *testing.T) {
	const session = "stale-config-session"
	started := make(chan struct{}, 1)
	release := make(chan struct{})
	var deletes atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete {
			deletes.Add(1)
			w.WriteHeader(http.StatusNoContent)
			return
		}
		var request struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		switch request.Method {
		case "initialize":
			select {
			case started <- struct{}{}:
			default:
			}
			<-release
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Mcp-Session-Id", session)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": request.ID,
				"result": map[string]any{
					"protocolVersion": "2025-06-18",
					"capabilities":    map[string]any{},
					"serverInfo":      map[string]any{"name": "stale-test", "version": "1"},
				},
			})
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"jsonrpc": "2.0", "id": request.ID,
				"result": map[string]any{"tools": []any{}},
			})
		default:
			http.Error(w, "unexpected method", http.StatusBadRequest)
		}
	}))
	defer server.Close()

	m := NewManager([]config.MCPServerConfig{{
		Name: "remote", Enabled: true, Transport: "streamable_http", URL: server.URL,
	}})
	type result struct {
		tools    []agentloop.Tool
		warnings []string
	}
	done := make(chan result, 1)
	go func() {
		tools, warnings := m.EnsureTools(context.Background())
		done <- result{tools: tools, warnings: warnings}
	}()
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("initialize did not start")
	}
	if err := m.SetEnabled("remote", false); err != nil {
		t.Fatalf("disable server: %v", err)
	}
	close(release)
	select {
	case got := <-done:
		if len(got.tools) != 0 || len(got.warnings) == 0 || !strings.Contains(strings.ToLower(strings.Join(got.warnings, " ")), "configuration changed") {
			t.Fatalf("stale startup returned tools=%d warnings=%v", len(got.tools), got.warnings)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("stale startup did not finish")
	}
	rows := m.List()
	if len(rows) != 1 || rows[0].Enabled || rows[0].Connected {
		t.Fatalf("disabled server was reinstalled: %+v", rows)
	}
	if got := deletes.Load(); got != 1 {
		t.Fatalf("stale session DELETE calls=%d, want 1", got)
	}
}

func TestRestartApprovalCannotAuthorizeChangedConfiguration(t *testing.T) {
	var oldRequests, newRequests atomic.Int32
	oldServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		oldRequests.Add(1)
		http.Error(w, "must not connect", http.StatusInternalServerError)
	}))
	defer oldServer.Close()
	newServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		newRequests.Add(1)
		http.Error(w, "must not connect", http.StatusInternalServerError)
	}))
	defer newServer.Close()

	m := NewManager([]config.MCPServerConfig{{
		Name: "remote", Enabled: true, Transport: "streamable_http", URL: oldServer.URL,
	}})
	approver := policy.ApproverFunc(func(_ context.Context, req policy.ApprovalRequest) (policy.Decision, error) {
		if !strings.Contains(req.Args, oldServer.URL) {
			t.Errorf("approval did not describe old endpoint: %s", req.Args)
		}
		if err := m.Upsert(config.MCPServerConfig{
			Name: "remote", Enabled: true, Transport: "streamable_http", URL: newServer.URL,
		}); err != nil {
			t.Errorf("replace config during approval: %v", err)
		}
		return policy.Decision{Allowed: true}, nil
	})
	_, err := m.RestartApproved(context.Background(), "remote", approver)
	if err == nil || !strings.Contains(strings.ToLower(err.Error()), "configuration changed") {
		t.Fatalf("changed configuration used stale approval: %v", err)
	}
	if oldRequests.Load() != 0 || newRequests.Load() != 0 {
		t.Fatalf("approval mismatch caused network requests old=%d new=%d", oldRequests.Load(), newRequests.Load())
	}
}
