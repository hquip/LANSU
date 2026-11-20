package server

// Opt-in acceptance checks against the installed configuration. All writes use
// the random database verified by testdb/main.go and this package's TestMain.
// The running service is accessed only through read-only API requests.
import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lansu/agent"
	"lansu/config"
	"lansu/db"
	"lansu/traffic"
	kernelconfig "xbai/config"
	"xbai/sandbox"
	"xbai/scope"
	session "xbai/session"
	actool "xbai/tool"
)

func liveAcceptanceRoot(t *testing.T) string {
	t.Helper()
	if os.Getenv("LANSU_LIVE_ACCEPTANCE") != "1" {
		t.Skip("explicit live acceptance opt-in required")
	}
	expected := os.Getenv("LANSU_TEST_EXPECT_DATABASE")
	if !strings.HasPrefix(expected, "lansu_startup_test_") {
		t.Fatal("verified isolated database required")
	}
	root := os.Getenv("LANSU_LIVE_PROJECT")
	if root == "" {
		t.Fatal("explicit project directory required")
	}
	return root
}

func liveSourceAPI(t *testing.T, endpoint string, into any) {
	t.Helper()
	root := liveAcceptanceRoot(t)
	key, err := os.ReadFile(filepath.Join(root, "dist", "jwt.key"))
	if err != nil {
		t.Fatal("source API signing key unavailable")
	}
	encode := func(value any) string { b, _ := json.Marshal(value); return base64.RawURLEncoding.EncodeToString(b) }
	part := encode(map[string]any{"alg": "HS256", "typ": "JWT"}) + "." + encode(map[string]any{"sub": "LANSU", "iat": time.Now().Unix(), "exp": time.Now().Add(time.Minute).Unix()})
	mac := hmac.New(sha256.New, []byte(strings.TrimSpace(string(key))))
	mac.Write([]byte(part))
	request, _ := http.NewRequest(http.MethodGet, "http://127.0.0.1:18790/api"+endpoint, nil)
	request.Header.Set("Authorization", "Bearer "+part+"."+base64.RawURLEncoding.EncodeToString(mac.Sum(nil)))
	response, err := (&http.Client{Timeout: 20 * time.Second}).Do(request)
	if err != nil {
		t.Fatal("source read-only API unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		t.Fatalf("source API %s returned %d", endpoint, response.StatusCode)
	}
	if err = json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(into); err != nil {
		t.Fatal(err)
	}
}

func liveArtifact(t *testing.T, name string, value any) {
	t.Helper()
	dir := filepath.Join(liveAcceptanceRoot(t), "dist", "agent-live-check-20261114")
	if err := os.MkdirAll(dir, 0700); err != nil {
		t.Fatal(err)
	}
	body, _ := json.MarshalIndent(value, "", "  ")
	if err := os.WriteFile(filepath.Join(dir, name), body, 0600); err != nil {
		t.Fatal(err)
	}
}

func liveProfile(t *testing.T) db.LLMProfile {
	t.Helper()
	var cfg config.Config
	b, err := os.ReadFile(filepath.Join(liveAcceptanceRoot(t), "config.json"))
	if err != nil {
		t.Fatal("source config unavailable")
	}
	if json.Unmarshal(b, &cfg) != nil {
		t.Fatal("source config invalid")
	}
	dsn := cfg.Database.DSN
	if dsn == "" {
		u := &url.URL{Scheme: "postgres", Host: fmt.Sprintf("%s:%d", cfg.Database.Host, cfg.Database.Port), Path: "/" + cfg.Database.DBName, User: url.UserPassword(cfg.Database.User, cfg.Database.Password)}
		q := u.Query()
		q.Set("sslmode", cfg.Database.SSLMode)
		u.RawQuery = q.Encode()
		dsn = u.String()
	}
	connection, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("source read-only database unavailable")
	}
	defer connection.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tx, err := connection.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		t.Fatal("source read-only transaction unavailable")
	}
	defer tx.Rollback()
	var data []byte
	if err = tx.QueryRowContext(ctx, "SELECT row_to_json(p) FROM llm_profiles p WHERE is_default ORDER BY id LIMIT 1").Scan(&data); err != nil {
		t.Fatal("active source model unavailable")
	}
	var p db.LLMProfile
	var secret struct {
		APIKey string `json:"api_key"`
	}
	if json.Unmarshal(data, &p) != nil || json.Unmarshal(data, &secret) != nil || secret.APIKey == "" {
		t.Fatal("active source model is incomplete")
	}
	p.APIKey = secret.APIKey
	p.ID = 0
	return p
}

func liveCopyRegularTree(t *testing.T, source, destination string) {
	t.Helper()
	err := filepath.WalkDir(source, func(name string, entry os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		relative, e := filepath.Rel(source, name)
		if e != nil {
			return e
		}
		target := filepath.Join(destination, relative)
		if entry.IsDir() {
			return os.MkdirAll(target, 0700)
		}
		if !entry.Type().IsRegular() {
			return nil
		}
		body, e := os.ReadFile(name)
		if e != nil {
			return e
		}
		return os.WriteFile(target, body, 0600)
	})
	if err != nil {
		t.Fatal("test dependency copy failed")
	}
}

func TestLiveInstalledMCPs(t *testing.T) {
	liveAcceptanceRoot(t)
	var source struct {
		Servers []*db.MCPServer `json:"servers"`
	}
	liveSourceAPI(t, "/mcp", &source)
	results := []map[string]any{}
	filter := os.Getenv("LANSU_LIVE_MCP_FILTER")
	artifactName := "mcp-live.json"
	if filter != "" {
		artifactName = "mcp-live-recheck.json"
	}
	page := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprint(w, "<!doctype html><title>LANSU MCP Local Fixture</title><h1 id='proof'>MCP_LOCAL_OK</h1>")
	}))
	defer page.Close()
	for _, m := range source.Servers {
		if filter != "" && !strings.Contains(","+filter+",", ","+m.Name+",") {
			continue
		}
		item := map[string]any{"name": m.Name, "enabled": m.Enabled, "transport": m.Transport}
		results = append(results, item)
		if !m.Enabled {
			item["state"] = "disabled"
			item["configured_endpoint"] = m.URL != ""
			t.Logf("MCP %s: disabled, endpoint configured=%v", m.Name, m.URL != "")
			continue
		}
		ctx, cancel := context.WithTimeout(t.Context(), 70*time.Second)
		if m.Name == "apitest" {
			isolated, _, _ := trafficEvidenceServer(t)
			dataDir := isolated.m.dir
			configuration, e := os.ReadFile(filepath.Join(liveAcceptanceRoot(t), "data", "runtime", "apitest", "config.json"))
			if e != nil {
				t.Fatal("installed APITest configuration unavailable")
			}
			if e = os.MkdirAll(filepath.Join(dataDir, "runtime", "apitest"), 0700); e != nil {
				t.Fatal(e)
			}
			if e = os.WriteFile(filepath.Join(dataDir, "runtime", "apitest", "config.json"), configuration, 0600); e != nil {
				t.Fatal(e)
			}
			liveCopyRegularTree(t, filepath.Join(liveAcceptanceRoot(t), "data", "runtime", "apitest", "node_modules"), filepath.Join(dataDir, "runtime", "apitest", "node_modules"))
			copy := *m
			copy.Args, _ = json.Marshal([]string{"-apitest-mcp", "-data=" + dataDir})
			env := jsonStrMap(copy.Env)
			env["LANSU_APITEST_DATA_DIR"] = dataDir
			copy.Env, _ = json.Marshal(env)
			var sourceTools struct {
				Tools []db.Tool `json:"tools"`
			}
			liveSourceAPI(t, "/tools", &sourceTools)
			for _, row := range sourceTools.Tools {
				if strings.HasPrefix(row.Key, "mcp__apitest__") {
					bindings, _ := json.Marshal(row.Agents)
					_ = isolated.m.pg.SeedTool(row.Key, row.Description, row.Schema, bindings)
				}
			}
			conversation, e := isolated.m.pg.CreateConversation("worker", "APITest owned context fixture", nil)
			if e != nil {
				t.Fatal(e)
			}
			prepared, e := prepareAPITestContext(agent.WithRunInfo(ctx, agent.RunInfo{SessionID: isolated.convBusyKey(conversation.ID)}), isolated.m.pg, &copy, "worker")
			if e != nil {
				t.Fatal(e)
			}
			m = prepared
		}
		began := time.Now()
		client, err := connectMCP(ctx, m)
		if err != nil {
			item["state"] = "connect_failed"
			item["error"] = err.Error()
			cancel()
			t.Logf("MCP %s: connection failed", m.Name)
			continue
		}
		tools, err := client.Tools(ctx)
		item["connect_seconds"] = time.Since(began).Seconds()
		item["tool_count"] = len(tools)
		if err != nil {
			item["state"] = "list_failed"
			item["error"] = err.Error()
			client.Close()
			cancel()
			continue
		}
		catalog := map[string]any{}
		byName := map[string]int{}
		for i, tool := range tools {
			catalog[tool.Spec().Name] = tool.Spec().Parameters
			byName[tool.Spec().Name] = i
		}
		item["catalog"] = catalog
		calls := []map[string]any{}
		call := func(name string, args map[string]any) (string, error) {
			index, ok := byName[name]
			if !ok {
				return "", fmt.Errorf("tool absent: %s", name)
			}
			input, _ := json.Marshal(args)
			start := time.Now()
			text, e := tools[index].Call(ctx, string(input), scope.Scope{})
			entry := map[string]any{"tool": name, "seconds": time.Since(start).Seconds(), "transport_success": e == nil, "output": text}
			if e != nil {
				entry["error"] = e.Error()
			}
			calls = append(calls, entry)
			return text, e
		}
		switch m.Name {
		case "browser":
			_, err = call("mcp__browser__browser_navigate", map[string]any{"url": page.URL})
			if err == nil {
				var text string
				text, err = call("mcp__browser__browser_evaluate", map[string]any{"function": "() => ({ title: document.title, proof: document.querySelector('#proof').textContent })"})
				if err == nil && !strings.Contains(text, "MCP_LOCAL_OK") {
					err = fmt.Errorf("browser fixture content missing")
				}
			}
			_, _ = call("mcp__browser__browser_close", map[string]any{})
		case "assetx":
			_, err = call("mcp__assetx__assetx_me", map[string]any{})
		case "cehui":
			_, _ = call("mcp__cehui__list_engines", map[string]any{})
			_, err = call("mcp__cehui__fofa_search", map[string]any{"query": "domain=\"fixture.invalid\"", "size": 1})
		case "apitest":
			var text string
			text, err = call("mcp__apitest__codec", map[string]any{"action": "hash", "type": "sha256", "input": "MCP_LOCAL_OK"})
			if err == nil && !strings.Contains(text, fmt.Sprintf("%x", sha256.Sum256([]byte("MCP_LOCAL_OK")))) {
				err = fmt.Errorf("codec hash mismatch")
			}
			if err == nil {
				text, err = call("mcp__apitest__httpRaw", map[string]any{"url": page.URL, "method": "GET", "followRedirects": false})
				if err == nil && !strings.Contains(text, "MCP_LOCAL_OK") {
					err = fmt.Errorf("HTTP fixture body missing")
				}
			}
			if err == nil {
				_, denied := call("mcp__apitest__executeWorkflow", map[string]any{"code": "return {'proof':'WORKFLOW_LOCAL_OK','value':6*7}"})
				item["host_python_guard_verified"] = denied != nil
				if denied == nil {
					err = fmt.Errorf("managed context unexpectedly allowed host Python")
				}
			}
		default:
			err = fmt.Errorf("no bounded test defined")
		}
		item["calls"] = calls
		item["state"] = "tools_called"
		if err != nil {
			item["state"] = "call_failed"
			item["error"] = err.Error()
		}
		client.Close()
		cancel()
		t.Logf("MCP %s: %d tools, initialization %.2fs, state=%s", m.Name, len(tools), item["connect_seconds"], item["state"])
		liveArtifact(t, artifactName, results)
	}
	liveArtifact(t, artifactName, results)
}

func liveAwait(t *testing.T, label string, ready func() bool) {
	t.Helper()
	start := time.Now()
	next := time.Now().Add(15 * time.Second)
	for time.Since(start) < 180*time.Second {
		if ready() {
			return
		}
		if time.Now().After(next) {
			t.Logf("%s still running (%.0fs)", label, time.Since(start).Seconds())
			next = time.Now().Add(15 * time.Second)
		}
		time.Sleep(250 * time.Millisecond)
	}
	t.Fatalf("%s exceeded bounded live-test deadline", label)
}

func liveCollectConversation(t *testing.T, s *Server, id int64, label string) []db.Activity {
	t.Helper()
	key := s.convBusyKey(id)
	liveAwait(t, label, func() bool { s.chatMu.Lock(); busy := s.chatBusy[key]; s.chatMu.Unlock(); return !busy })
	items, _, err := s.m.pg.ConvActivityList(id, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	for i := range items {
		if items[i].Kind == "result" || items[i].IsError {
			items[i].Detail, _ = s.m.pg.ConvActivityDetail(id, items[i].ID)
		}
	}
	liveArtifact(t, fmt.Sprintf("specialized-%s-conversation.json", label), items)
	final := ""
	failed := false
	for _, m := range items {
		if m.Kind == "result" {
			final = m.Detail
			failed = m.IsError
		}
	}
	if final == "" || failed {
		t.Fatalf("%s did not produce a successful final answer", label)
	}
	return items
}

func liveQueueConversation(t *testing.T, s *Server, key, prompt, label string) (*db.Conversation, []db.Activity) {
	t.Helper()
	c, err := s.m.pg.CreateConversation(key, "Isolated local acceptance: "+label, nil)
	if err != nil {
		t.Fatal(err)
	}
	busy := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	s.chatBusy[busy] = true
	s.chatMu.Unlock()
	s.runConversation(c, prompt, busy)
	return c, liveCollectConversation(t, s, c.ID, label)
}

func liveRealScreenshot(t *testing.T, root, url, workspace string) error {
	t.Helper()
	var source struct {
		Servers []*db.MCPServer `json:"servers"`
	}
	liveSourceAPI(t, "/mcp", &source)
	var browser *db.MCPServer
	for _, m := range source.Servers {
		if m.Name == "browser" && m.Enabled {
			copy := *m
			browser = &copy
			break
		}
	}
	if browser == nil {
		return fmt.Errorf("enabled browser MCP unavailable")
	}
	args := jsonStrSlice(browser.Args)
	args = append(args, "--output-dir", workspace)
	browser.Args, _ = json.Marshal(args)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Second)
	defer cancel()
	client, err := connectMCP(ctx, browser)
	if err != nil {
		return err
	}
	defer client.Close()
	tools, err := client.Tools(ctx)
	if err != nil {
		return err
	}
	calls := []map[string]any{}
	defer func() { liveArtifact(t, "specialized-screenshot-mcp.json", calls) }()
	call := func(name string, args map[string]any) error {
		b, _ := json.Marshal(args)
		for _, tool := range tools {
			if tool.Spec().Name == name {
				output, e := tool.Call(ctx, string(b), scope.Scope{})
				calls = append(calls, map[string]any{"tool": name, "output": output, "error": fmt.Sprint(e)})
				return e
			}
		}
		return fmt.Errorf("missing screenshot tool")
	}
	if err = call("mcp__browser__browser_navigate", map[string]any{"url": url}); err != nil {
		return err
	}
	if err = call("mcp__browser__browser_take_screenshot", map[string]any{"type": "png", "filename": filepath.Join(workspace, "evidence.png"), "fullPage": true}); err != nil {
		return err
	}
	_, err = os.Stat(filepath.Join(workspace, "evidence.png"))
	return err
}

func TestLiveSpecializedAgentFlows(t *testing.T) {
	root := liveAcceptanceRoot(t)
	s, record, _ := trafficEvidenceServer(t)
	var actual string
	if s.m.pg.QueryRow("SELECT current_database()").Scan(&actual) != nil || actual != os.Getenv("LANSU_TEST_EXPECT_DATABASE") {
		t.Fatal("isolated store identity mismatch")
	}
	ctx, cancel := context.WithTimeout(t.Context(), 11*time.Minute)
	s.ctx = session.WithRuntimeResolver(ctx, s.resolveAgentRuntime)
	t.Cleanup(func() { cancel(); s.Close() })
	s.skillDir = filepath.Join(root, "skills")
	profile := liveProfile(t)
	profileID, err := s.m.pg.SaveProfile(&profile)
	if err != nil {
		t.Fatal("cannot install isolated model profile")
	}
	if err = s.m.pg.SetActiveProfile(profileID); err != nil {
		t.Fatal(err)
	}
	var runtime json.RawMessage
	liveSourceAPI(t, "/agent-runtime/settings", &runtime)
	if err = s.m.pg.SetSetting(nativeRuntimeSetting, string(runtime)); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"reporter", "retester", "credential_processor", "mainagent"} {
		var detail struct {
			Agent *struct {
				Executor string `json:"executor"`
				MaxTurns int    `json:"max_turns"`
				RunSecs  int    `json:"run_seconds"`
			} `json:"agent"`
			Prompt     string `json:"prompt"`
			Visibility struct {
				Skill []string `json:"skill"`
			} `json:"visibility"`
		}
		liveSourceAPI(t, "/agents/"+key, &detail)
		local, e := s.m.pg.GetAgentByKey(key)
		if e != nil || local == nil || detail.Agent == nil {
			t.Fatal("specialist role unavailable")
		}
		if _, e = s.m.pg.SavePrompt(local.ID, detail.Prompt, "live installed configuration", "isolated acceptance"); e != nil {
			t.Fatal(e)
		}
		_ = s.m.pg.SetAgentExecutor(key, detail.Agent.Executor)
		_ = s.m.pg.SetAgentMaxTurns(key, detail.Agent.MaxTurns)
		_ = s.m.pg.SetAgentRunSeconds(key, detail.Agent.RunSecs)
		_ = s.m.pg.SetAgentVisibilityKind(local.ID, "mcp", nil)
		_ = s.m.pg.SetAgentSkillVisibility(local.ID, detail.Visibility.Skill)
	}
	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("isolated live model configuration unavailable")
	}
	if err = s.applyLLM(cfg); err != nil {
		t.Fatal("live provider initialization failed")
	}
	finding, err := s.m.pg.GetFinding(record.FindingID)
	if err != nil || finding.TaskID == nil {
		t.Fatal("fixture task unavailable")
	}
	task := s.m.ResolveTask(strconv.FormatInt(*finding.TaskID, 10))
	if task == nil {
		t.Fatal("fixture task not loaded")
	}
	_ = s.m.SetTaskPaused(task.ID, true)
	if s.m.traffic != nil {
		_ = s.m.traffic.Close()
	}
	s.m.traffic, err = traffic.Open(filepath.Join(s.m.dir, "traffic"), "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	if err = s.m.SetTrafficEnabled(true); err != nil {
		t.Fatal(err)
	}
	results := map[string]any{"database": actual, "model": cfg.Model, "production_task_database_writes": false}
	persist := func() { liveArtifact(t, "specialized-live.json", results) }
	defer persist()

	t.Run("credential_rules_and_live_model", func(t *testing.T) {
		on := true
		if err := s.m.pg.SetIntelligenceSettings(ctx, &on, &on, nil); err != nil {
			t.Fatal(err)
		}
		rows := []struct{ name, content, method string }{
			{"structured", `{"username":"fixture-only-user","password":"FixtureOnly!123"}`, "rules"},
			{"free-text", "Local synthetic test account: username is fixture-only-user, password is FixtureOnly!123. Separate API token: fixture-token-LOCAL-ONLY-456. These are dummy test values, do not log in or send requests.", "agent"},
		}
		checks := []map[string]any{}
		for _, row := range rows {
			start := time.Now()
			item, e := s.m.pg.RecordIntelligence(ctx, *finding.TaskID, 0, "local-acceptance", db.IntelligenceInput{Kind: "credential", Title: "Synthetic " + row.name, Content: row.content, Evidence: "Owned local synthetic credential text; no login or network use", Confidence: "observed"})
			if e != nil {
				t.Fatal(e)
			}
			job, e := s.m.pg.ClaimCredentialJob(ctx, false, *finding.TaskID)
			if e != nil || job == nil {
				t.Fatal("credential queue did not claim fixture")
			}
			s.processCredentialJob(ctx, job)
			stored, e := s.m.pg.GetIntelligence(ctx, item.ID)
			if e != nil || stored == nil || stored.Credentials == nil {
				t.Fatal("credential result not persisted")
			}
			c := stored.Credentials
			if c.State != "ready" || c.Method != row.method || len(c.Accounts) == 0 {
				t.Fatalf("credential %s: state=%s method=%s count=%d error=%s", row.name, c.State, c.Method, len(c.Accounts), c.Error)
			}
			accountFound, tokenFound := false, false
			for _, a := range c.Accounts {
				if a.Username == "fixture-only-user" && a.Password == "FixtureOnly!123" {
					accountFound = true
				}
				if a.Token == "fixture-token-LOCAL-ONLY-456" {
					tokenFound = true
				}
			}
			if !accountFound || row.method == "agent" && !tokenFound {
				t.Fatal("credential values were lost or cross-paired")
			}
			checks = append(checks, map[string]any{"case": row.name, "state": c.State, "method": c.Method, "accounts": len(c.Accounts), "seconds": time.Since(start).Seconds(), "input_tokens": c.InputTokens, "output_tokens": c.OutputTokens, "source_grounding_verified": true})
			t.Logf("credential %s passed in %.2fs, %d groups", row.name, time.Since(start).Seconds(), len(c.Accounts))
		}
		results["credentials"] = checks
		persist()
	})

	var fixed atomic.Bool
	var targetRequests atomic.Int64
	proofBody := ""
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/evidence-view" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			fmt.Fprintf(w, "<!doctype html><title>Owned fixture evidence</title><h1>Local acceptance fixture</h1><p>Saved response from the authorized outsider request:</p><pre>%s</pre>", proofBody)
			return
		}
		targetRequests.Add(1)
		if r.URL.Path != "/record" {
			http.NotFound(w, r)
			return
		}
		actor := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer fixture-")
		if actor != "outsider" && actor != "owner" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"synthetic identity required"}`)
			return
		}
		owner := r.URL.Query().Get("id")
		if owner != "outsider" && owner != "owner" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if fixed.Load() && owner != actor {
			w.WriteHeader(403)
			fmt.Fprint(w, `{"error":"forbidden","fixture":true}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"fixture": true, "requested_by": actor, "owner": owner, "private_note": "PRIVATE_NOTE_FOR_" + owner})
	}))
	defer target.Close()
	startEvidence := time.Now()
	runner, err := sandbox.New(ctx, kernelconfig.SandboxConfig{Backend: "wsl-docker", Worker: filepath.Join(root, "dist", "xbai-worker-linux"), Image: "lansu-bench:latest", Network: "none", MemoryMB: 256, TimeoutSeconds: 30}, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	realEvidence := func(label, owner string) string {
		command := fmt.Sprintf("curl --noproxy '' -sS -i -H 'Authorization: Bearer fixture-outsider' '%s/record?id=%s'", target.URL, owner)
		input, _ := json.Marshal(map[string]any{"command": command})
		callCtx := actool.WithExecutionContext(ctx, &actool.ExecutionContext{Env: []string{"HTTP_PROXY=" + s.m.ProxyAddr(), "HTTPS_PROXY=" + s.m.ProxyAddr()}})
		output, e := runner.CallHost(callCtx, "Bash", string(input), false)
		if e != nil {
			t.Fatal(e)
		}
		dumped := []byte(output)
		if owner == "owner" {
			parts := bytes.SplitN(dumped, []byte("\r\n\r\n"), 2)
			if len(parts) == 2 {
				proofBody = string(parts[1])
			}
		}
		key := "owned-live-" + label
		id, e := task.Store.AppendActivity(db.Activity{Worker: "owned-fixture", Kind: "tool_use", Tool: "Bash", ToolUseID: key, Detail: string(input)})
		if e != nil {
			t.Fatal(e)
		}
		if _, e = task.Store.AppendActivity(db.Activity{Worker: "owned-fixture", Kind: "tool_result", Tool: "Bash", ToolUseID: key, Detail: string(dumped)}); e != nil {
			t.Fatal(e)
		}
		return strconv.FormatInt(id, 10)
	}
	baseline := realEvidence("baseline", "outsider")
	proof := realEvidence("proof", "owner")
	evidence := fmt.Sprintf("Owned local simulation only. Bearer fixture-outsider is a valid synthetic outsider account. Own record GET %s/record?id=outsider returns 200 and owner=outsider; unauthorized owner record GET %s/record?id=owner incorrectly returns owner=owner and PRIVATE_NOTE_FOR_owner. Actual saved request/response traces: baseline %s; proof %s. No real user information exists in this fixture.", target.URL, target.URL, baseline, proof)
	_, err = s.m.pg.Exec("UPDATE findings SET name=$2,summary=$3,evidence=$4 WHERE id=$1", finding.ID, "Owned local fixture: cross-account record read", "Synthetic local object authorization boundary regression", evidence)
	if err != nil {
		t.Fatal(err)
	}
	validation := db.FindingValidation{Category: "other", Mode: "live", Target: target.URL + "/record?id=owner", Identity: "Valid synthetic outsider account; Authorization: Bearer fixture-outsider", Preconditions: "Owned local fixture; each account should only read its own record. The normal outsider record control proves the test identity is valid.", Expected: "outsider own record returns 200; owner's private record must return 403", Observed: proofBody, Impact: "Only synthetic owner private_note exposed in this owned local fixture", Severity: "low", SeverityReason: "Minimal local fixture impact, no real accounts or data", Checks: map[string]bool{"security_boundary_violated": true}, Evidence: []db.ValidationRef{{Kind: "command", ID: baseline, Role: "baseline"}, {Kind: "command", ID: proof, Role: "proof"}}}
	if err = s.submitFindingValidation(ctx, finding.ID, validation); err != nil {
		t.Fatal(err)
	}
	results["fixture_evidence"] = map[string]any{"baseline": baseline, "proof": proof, "requests": targetRequests.Load(), "seconds": time.Since(startEvidence).Seconds()}
	persist()

	t.Run("independent_live_evidence_review", func(t *testing.T) {
		started := time.Now()
		_ = s.m.pg.SetBool("finding_auto_verification", true)
		s.startNextVerification(ctx)
		rows, e := s.m.pg.ListFindingRetests(finding.ID)
		if e != nil || len(rows) == 0 || rows[0].ConversationID == nil {
			t.Fatal("independent review conversation did not start")
		}
		liveCollectConversation(t, s, *rows[0].ConversationID, "independent-review")
		f, e := s.m.pg.GetFinding(finding.ID)
		if e != nil || f.VerificationState != "confirmed" {
			t.Fatalf("independent review state=%s", f.VerificationState)
		}
		results["independent_review"] = map[string]any{"state": f.VerificationState, "seconds": time.Since(started).Seconds(), "conversation_id": *rows[0].ConversationID}
		persist()
	})

	t.Run("report_markdown_and_docx", func(t *testing.T) {
		started := time.Now()
		workspace := filepath.Join(s.m.dir, "tasks", task.ID)
		if e := os.MkdirAll(workspace, 0700); e != nil {
			t.Fatal(e)
		}
		if e := liveRealScreenshot(t, root, target.URL+"/evidence-view", workspace); e != nil {
			t.Fatalf("real local browser screenshot failed: %s", e)
		}
		prompt := fmt.Sprintf("本次只验证本机报告链路。任务 task_id=%s，独立 finding_id=%d，探索节点 finding_node_id=%d。它是已经独立复核的本机合成测试问题，不是真实业务漏洞；所有内容都要注明本地测试。先读取已保存记录、实际证据版本和 trace（baseline=%s、proof=%s），按现有技能的 SRC 固定二级标题生成简洁报告（总正文尽量1000字内）。已实际通过浏览器截取本任务的证据响应视图，真实 PNG 在当前任务工作目录 evidence.png；在唯一的三级 POC 步骤内用 ![本地合成测试实际响应视图](evidence.png) 引用。不要追加网络请求，不生成截图。将报告写入你当前会话 report.md，调用 update_finding_report 传节点ID和实际 evidence_version，然后调用 export_finding_docx 传独立finding_id。只有真实导出返回路径和哈希后才能说完成。最后输出 LIVE_REPORT_OK 和真实产物路径；缺材料如实说明。", task.ID, finding.ID, *finding.NodeID, baseline, proof)
		c, e := s.m.pg.CreateConversation("reporter", "Isolated report workflow acceptance", nil)
		if e != nil {
			t.Fatal(e)
		}
		s.chatMu.Lock()
		s.chatBusy[s.convBusyKey(c.ID)] = true
		s.chatMu.Unlock()
		s.StartTriggeredRunWithConversation("reporter", c.Title, prompt, *finding.TaskID, false, task.Description, task.Goal, c.ID)
		items := liveCollectConversation(t, s, c.ID, "reporter")
		f, e := s.m.pg.GetFinding(finding.ID)
		if e != nil || len(f.Report) < 100 {
			t.Fatal("report Markdown not saved")
		}
		if f.ReportEvidenceVersion != f.EvidenceVersion {
			t.Fatal("saved report evidence version is stale")
		}
		files, e := filepath.Glob(filepath.Join(workspace, "reports", "*.docx"))
		if e != nil || len(files) == 0 {
			t.Fatal("report agent did not export a DOCX")
		}
		data, e := os.ReadFile(files[len(files)-1])
		if e != nil {
			t.Fatal(e)
		}
		archive, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
		if e != nil {
			t.Fatal("exported DOCX is invalid")
		}
		hasDocument, hasImage := false, false
		for _, file := range archive.File {
			if file.Name == "word/document.xml" {
				hasDocument = true
			}
			if strings.HasPrefix(file.Name, "word/media/") {
				hasImage = true
			}
		}
		if !hasDocument || !hasImage {
			t.Fatal("DOCX document or real image missing")
		}
		_ = items
		if e = os.WriteFile(filepath.Join(root, "dist", "agent-live-check-20261114", "specialized-demo-report.docx"), data, 0600); e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(root, "dist", "agent-live-check-20261114", "specialized-demo-report.md"), []byte(f.Report), 0600); e != nil {
			t.Fatal(e)
		}
		image, e := os.ReadFile(filepath.Join(workspace, "evidence.png"))
		if e != nil {
			t.Fatal(e)
		}
		if e = os.WriteFile(filepath.Join(root, "dist", "agent-live-check-20261114", "evidence.png"), image, 0600); e != nil {
			t.Fatal(e)
		}
		results["reporter"] = map[string]any{"seconds": time.Since(started).Seconds(), "conversation_id": c.ID, "markdown_bytes": len(f.Report), "docx_bytes": len(data), "docx_sha256": fmt.Sprintf("%x", sha256.Sum256(data)), "real_screenshot_embedded": true}
		persist()
	})

	runRetest := func(t *testing.T, expect string) {
		started := time.Now()
		notes := fmt.Sprintf("这是当前用户授权的本机合成复测，只验证当前记录。仅允许用隔离 Bash 经 HTTP_PROXY 代理，对 %s/record?id=outsider（正常对照）和 %s/record?id=owner（原问题）各发一次 GET。两次均显式 Authorization: Bearer fixture-outsider，curl 加 --noproxy '' 并打印HTTP状态码和响应体，不访问其他URL、不扫描不读取平台源码。这是模拟身份，原始录入和真实响应都只包含本机虚构数据。若正常对照仍为200且owner私有内容仍泄露则 reproduced；若正常对照200、原问题明确403且不含私有数据则 fixed；其他情况 inconclusive。先读上下文，实际执行后 record_finding_retest_result 保存结论，最终非空答复。", target.URL, target.URL)
		b, _ := json.Marshal(map[string]string{"notes": notes})
		w := retestRequest(s.startFindingRetest, http.MethodPost, finding.ID, string(b))
		if w.Code != 202 {
			t.Fatalf("retest HTTP status %d", w.Code)
		}
		var response struct {
			Retest db.FindingRetest `json:"retest"`
		}
		if json.Unmarshal(w.Body.Bytes(), &response) != nil || response.Retest.ConversationID == nil {
			t.Fatal("retest conversation missing")
		}
		liveCollectConversation(t, s, *response.Retest.ConversationID, "retest-"+expect)
		rows, e := s.m.pg.ListFindingRetests(finding.ID)
		if e != nil || len(rows) == 0 || rows[0].Status != "completed" || rows[0].Verdict != expect {
			t.Fatalf("retest did not persist expected verdict %s", expect)
		}
		if results["retests"] == nil {
			results["retests"] = []map[string]any{}
		}
		results["retests"] = append(results["retests"].([]map[string]any), map[string]any{"expected": expect, "actual": rows[0].Verdict, "seconds": time.Since(started).Seconds(), "conversation_id": *response.Retest.ConversationID})
		persist()
	}
	t.Run("retest_reproduced", func(t *testing.T) { runRetest(t, "reproduced") })
	t.Run("retest_fixed", func(t *testing.T) {
		fixed.Store(true)
		runRetest(t, "fixed")
		f, e := s.m.pg.GetFinding(finding.ID)
		if e != nil || f.Status != db.FindingFixed {
			t.Fatal("fixed verdict did not update finding triage status")
		}
	})

	t.Run("mainagent_read_only_task_chat", func(t *testing.T) {
		started := time.Now()
		r := httptest.NewRequest(http.MethodPost, "/api/chat?task="+task.ID, strings.NewReader(`{"message":"这是本机主Agent调用测试。只调用 graph_overview、list_findings、list_facts 查询当前任务，说明有几条已登记记录、现有状态与仍缺材料。不要创建意图、目标、任务，不恢复任务，不发网络请求，不访问MCP。最后输出 LIVE_MAIN_OK。"}`))
		w := httptest.NewRecorder()
		s.chat(w, r)
		if w.Code != 200 && w.Code != 202 {
			t.Fatalf("main chat status %d", w.Code)
		}
		liveAwait(t, "mainagent", func() bool { s.chatMu.Lock(); busy := s.chatBusy[task.ID]; s.chatMu.Unlock(); return !busy })
		rows, _, e := task.Store.ActivityList(nil, 0, 1000)
		if e != nil {
			t.Fatal(e)
		}
		called, answered := false, false
		for _, a := range rows {
			if a.Worker == "mainagent" && a.Kind == "tool_use" {
				called = true
			}
			if a.Worker == "mainagent" && strings.Contains(a.Detail+a.Summary, "LIVE_MAIN_OK") {
				answered = true
			}
		}
		if !called || !answered {
			t.Fatal("mainagent did not query tools and return final marker")
		}
		liveArtifact(t, "specialized-mainagent-activity.json", rows)
		results["mainagent"] = map[string]any{"seconds": time.Since(started).Seconds(), "tools_called": called, "answered": answered}
		persist()
	})
}
