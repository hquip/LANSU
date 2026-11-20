package agentcore

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	models "xbai/scope"
)

func TestFileWatchReadSummaryAndClearFalse(t *testing.T) {
	id := "watch-test-" + time.Now().UTC().Format("150405.000000000")
	now := time.Now().UTC()
	w := &fileWatcher{
		ID:       id,
		Path:     ".",
		Started:  now,
		LastScan: now,
		changes: []watchChange{
			{Path: "a.txt", Kind: "modified", At: now},
			{Path: "b.txt", Kind: "created", At: now},
		},
		seen: map[string]fileStamp{},
	}
	fileWatchers.mu.Lock()
	fileWatchers.items[id] = w
	fileWatchers.mu.Unlock()
	defer func() {
		fileWatchers.mu.Lock()
		delete(fileWatchers.items, id)
		fileWatchers.mu.Unlock()
	}()

	read := &FileWatchReadTool{}
	out, err := read.Call(context.Background(), `{"id":"`+id+`","clear":false,"summary":true}`, models.Scope{})
	if err != nil {
		t.Fatalf("read summary: %v", err)
	}
	var summary map[string]any
	if err := json.Unmarshal([]byte(out), &summary); err != nil {
		t.Fatalf("decode summary: %v\n%s", err, out)
	}
	if int(summary["change_count"].(float64)) != 2 {
		t.Fatalf("unexpected change_count: %#v", summary["change_count"])
	}
	if len(w.changes) != 2 {
		t.Fatalf("clear=false should keep pending changes, got %d", len(w.changes))
	}
	if _, err := read.Call(context.Background(), `{"id":"`+id+`"}`, models.Scope{}); err != nil {
		t.Fatalf("read clear: %v", err)
	}
	if len(w.changes) != 0 {
		t.Fatalf("default read should clear changes, got %d", len(w.changes))
	}
}

func TestFileWatchSnapshotDetectsRiskWithoutClearing(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	id := "watch-snapshot-test-" + time.Now().UTC().Format("150405.000000000")
	w := &fileWatcher{
		ID:       id,
		Root:     root,
		Path:     root,
		Started:  time.Now().UTC(),
		LastScan: time.Now().UTC(),
		seen:     snapshotFiles(root, root, "**/*"),
	}
	fileWatchers.mu.Lock()
	fileWatchers.items[id] = w
	fileWatchers.mu.Unlock()
	defer func() {
		fileWatchers.mu.Lock()
		delete(fileWatchers.items, id)
		fileWatchers.mu.Unlock()
	}()

	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	snapshot := &FileWatchSnapshotTool{}
	out, err := snapshot.Call(context.Background(), `{"id":"`+id+`"}`, models.Scope{})
	if err != nil {
		t.Fatalf("snapshot: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode snapshot: %v\n%s", err, out)
	}
	if got["overwrite_risk"] != "high" || got["safe_to_overwrite"] != false {
		t.Fatalf("expected high overwrite risk, got %#v", got)
	}
	if int(got["new_change_count"].(float64)) != 1 {
		t.Fatalf("expected one new change, got %#v", got["new_change_count"])
	}
	if len(w.changes) != 1 {
		t.Fatalf("snapshot should keep pending changes, got %d", len(w.changes))
	}
}

func TestFileWatchCheckSpecificPaths(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "a.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "b.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	id := "watch-check-test-" + time.Now().UTC().Format("150405.000000000")
	w := &fileWatcher{
		ID:       id,
		Root:     root,
		Path:     root,
		Started:  time.Now().UTC(),
		LastScan: time.Now().UTC(),
		seen:     snapshotFiles(root, root, "**/*.go"),
	}
	fileWatchers.mu.Lock()
	fileWatchers.items[id] = w
	fileWatchers.mu.Unlock()
	defer func() {
		fileWatchers.mu.Lock()
		delete(fileWatchers.items, id)
		fileWatchers.mu.Unlock()
	}()

	if err := os.WriteFile(filepath.Join(root, "src", "a.go"), []byte("package main\n// user edit\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	check := &FileWatchCheckTool{}
	out, err := check.Call(context.Background(), `{"id":"`+id+`","paths":["src/a.go"]}`, models.Scope{})
	if err != nil {
		t.Fatalf("check changed path: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode changed check: %v\n%s", err, out)
	}
	if got["safe_to_overwrite"] != false || got["overwrite_risk"].(map[string]any)["level"] != "high" {
		t.Fatalf("expected unsafe high risk for changed path: %#v", got)
	}
	matches := got["matched_changes"].([]any)
	if len(matches) != 1 {
		t.Fatalf("expected one matched change, got %#v", matches)
	}

	out, err = check.Call(context.Background(), `{"id":"`+id+`","paths":["src/b.go"]}`, models.Scope{})
	if err != nil {
		t.Fatalf("check unrelated path: %v", err)
	}
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode unrelated check: %v\n%s", err, out)
	}
	if got["safe_to_overwrite"] != true {
		t.Fatalf("expected unrelated path safe, got %#v", got)
	}
	if len(w.changes) == 0 {
		t.Fatalf("check should not clear pending watcher changes")
	}
}

func TestWatcherPolicyBlocksWorkspaceWritesAndPatches(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "a.txt")
	if err := os.WriteFile(path, []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	id := "watch-policy-test-" + time.Now().UTC().Format("150405.000000000")
	w := &fileWatcher{
		ID:       id,
		Root:     root,
		Path:     root,
		Started:  time.Now().UTC(),
		LastScan: time.Now().UTC(),
		seen:     snapshotFiles(root, root, "**/*"),
	}
	fileWatchers.mu.Lock()
	fileWatchers.items[id] = w
	fileWatchers.mu.Unlock()
	defer func() {
		fileWatchers.mu.Lock()
		delete(fileWatchers.items, id)
		fileWatchers.mu.Unlock()
	}()

	if err := os.WriteFile(path, []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	write := &WriteFileTool{workspaceTool{Root: root}}
	_, err := write.Call(context.Background(), `{"path":"a.txt","content":"agent\n","watcher_policy":"block","watcher_id":"`+id+`"}`, models.Scope{})
	if err == nil || !strings.Contains(err.Error(), "refused overwrite") {
		t.Fatalf("expected watcher policy to block write, got %v", err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "two\n" {
		t.Fatalf("blocked write should keep user content, got %q", string(b))
	}

	patch := &ApplyPatchTool{workspaceTool{Root: root}}
	args, err := json.Marshal(map[string]any{
		"patch":          "*** Begin Patch\n*** Update File: a.txt\n@@\n-two\n+three\n*** End Patch",
		"watcher_policy": "block",
		"watcher_id":     id,
	})
	if err != nil {
		t.Fatal(err)
	}
	_, err = patch.Call(context.Background(), string(args), models.Scope{})
	if err == nil || !strings.Contains(err.Error(), "refused overwrite") {
		t.Fatalf("expected watcher policy to block patch, got %v", err)
	}
	b, err = os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != "two\n" {
		t.Fatalf("blocked patch should keep user content, got %q", string(b))
	}
}

func TestShellReadWaitsForNewOutput(t *testing.T) {
	id := "shell-test-" + time.Now().UTC().Format("150405.000000000")
	s := &shellSession{ID: id, Command: "test", StartedAt: time.Now().UTC(), notify: make(chan struct{}, 1)}
	shellSessions.mu.Lock()
	shellSessions.sessions[id] = s
	shellSessions.mu.Unlock()
	defer func() {
		shellSessions.mu.Lock()
		delete(shellSessions.sessions, id)
		shellSessions.mu.Unlock()
	}()

	go func() {
		time.Sleep(50 * time.Millisecond)
		s.output.write("hello\n")
		s.signalOutput()
	}()
	read := &ShellReadTool{}
	out, err := read.Call(context.Background(), `{"id":"`+id+`","cursor":0,"wait_ms":1000}`, models.Scope{})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(out, "hello") {
		t.Fatalf("expected waited output, got %s", out)
	}
}

func TestShellWaitReturnsWhenSessionFinishes(t *testing.T) {
	id := "shell-wait-test-" + time.Now().UTC().Format("150405.000000000")
	s := &shellSession{ID: id, Command: "test", StartedAt: time.Now().UTC(), notify: make(chan struct{}, 1)}
	shellSessions.mu.Lock()
	shellSessions.sessions[id] = s
	shellSessions.mu.Unlock()
	defer func() {
		shellSessions.mu.Lock()
		delete(shellSessions.sessions, id)
		shellSessions.mu.Unlock()
	}()

	go func() {
		time.Sleep(50 * time.Millisecond)
		s.output.write("done output\n")
		code := 0
		shellSessions.mu.Lock()
		s.Done = true
		s.Exit = "0"
		s.ExitCode = &code
		shellSessions.mu.Unlock()
		s.signalOutput()
	}()
	wait := &ShellWaitTool{}
	out, err := wait.Call(context.Background(), `{"id":"`+id+`","timeout_ms":1000}`, models.Scope{})
	if err != nil {
		t.Fatalf("wait: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode wait: %v\n%s", err, out)
	}
	if got["done"] != true || got["timed_out"] != false {
		t.Fatalf("expected completed wait, got %#v", got)
	}
	if int(got["exit_code"].(float64)) != 0 || !strings.Contains(got["output"].(string), "done output") {
		t.Fatalf("expected exit code and output, got %#v", got)
	}
}

func TestShellWaitTimeoutReturnsCurrentOutput(t *testing.T) {
	id := "shell-wait-timeout-test-" + time.Now().UTC().Format("150405.000000000")
	s := &shellSession{ID: id, Command: "test", StartedAt: time.Now().UTC(), notify: make(chan struct{}, 1)}
	s.output.write("partial\n")
	shellSessions.mu.Lock()
	shellSessions.sessions[id] = s
	shellSessions.mu.Unlock()
	defer func() {
		shellSessions.mu.Lock()
		delete(shellSessions.sessions, id)
		shellSessions.mu.Unlock()
	}()

	wait := &ShellWaitTool{}
	out, err := wait.Call(context.Background(), `{"id":"`+id+`","timeout_ms":20}`, models.Scope{})
	if err != nil {
		t.Fatalf("wait timeout: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode wait timeout: %v\n%s", err, out)
	}
	if got["done"] == true || got["timed_out"] != true {
		t.Fatalf("expected timed out running session, got %#v", got)
	}
	if !strings.Contains(got["output"].(string), "partial") {
		t.Fatalf("expected partial output, got %#v", got)
	}
}

func TestShellStatusReportsCursorAndLastWrite(t *testing.T) {
	id := "shell-status-test-" + time.Now().UTC().Format("150405.000000000")
	now := time.Now().UTC()
	s := &shellSession{
		ID:        id,
		Command:   "test",
		PID:       1234,
		Env:       []string{"FOO"},
		StartedAt: now.Add(-time.Second),
		notify:    make(chan struct{}, 1),
		Writes:    []shellSessionWrite{{At: now, Bytes: 4, Text: "ping"}},
	}
	s.output.write("hello\n")
	shellSessions.mu.Lock()
	shellSessions.sessions[id] = s
	shellSessions.mu.Unlock()
	defer func() {
		shellSessions.mu.Lock()
		delete(shellSessions.sessions, id)
		shellSessions.mu.Unlock()
	}()

	status := &ShellStatusTool{}
	out, err := status.Call(context.Background(), `{"id":"`+id+`"}`, models.Scope{})
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode status: %v\n%s", err, out)
	}
	if int(got["output_bytes"].(float64)) == 0 || int(got["next_cursor"].(float64)) == 0 {
		t.Fatalf("expected output cursor fields, got %#v", got)
	}
	if got["last_write"] != "ping" {
		t.Fatalf("expected last_write ping, got %#v", got["last_write"])
	}
	if int(got["pid"].(float64)) != 1234 {
		t.Fatalf("expected pid in status, got %#v", got["pid"])
	}
	env, ok := got["env"].([]any)
	if !ok || len(env) != 1 || env[0] != "FOO" {
		t.Fatalf("expected env keys in status, got %#v", got["env"])
	}
}

func TestShellProbeReturnsStatusOutputAndPortChecks(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port

	id := "shell-probe-test-" + time.Now().UTC().Format("150405.000000000")
	s := &shellSession{ID: id, Command: "serve", Dir: t.TempDir(), PID: 4321, StartedAt: time.Now().UTC(), notify: make(chan struct{}, 1)}
	s.output.write("server ready\n")
	shellSessions.mu.Lock()
	shellSessions.sessions[id] = s
	shellSessions.mu.Unlock()
	defer func() {
		shellSessions.mu.Lock()
		delete(shellSessions.sessions, id)
		shellSessions.mu.Unlock()
	}()

	body, _ := json.Marshal(map[string]any{
		"id":        id,
		"cursor":    0,
		"max_bytes": 4096,
		"ports": []map[string]any{{
			"name":       "dev-server",
			"host":       "127.0.0.1",
			"port":       port,
			"timeout_ms": 1000,
		}},
	})
	out, err := (&ShellProbeTool{}).Call(context.Background(), string(body), models.Scope{AllowedDomains: []string{"127.0.0.1"}})
	if err != nil {
		t.Fatalf("probe: %v\n%s", err, out)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode probe: %v\n%s", err, out)
	}
	status := got["status"].(map[string]any)
	if status["id"] != id || int(status["pid"].(float64)) != 4321 {
		t.Fatalf("unexpected status: %#v", status)
	}
	output := got["output"].(map[string]any)
	if !strings.Contains(output["text"].(string), "server ready") {
		t.Fatalf("expected probe output, got %#v", output)
	}
	if got["ports_ready"] != true {
		t.Fatalf("expected ports_ready=true, got %#v", got)
	}
	ports := got["ports"].([]any)
	if len(ports) != 1 || ports[0].(map[string]any)["open"] != true || ports[0].(map[string]any)["name"] != "dev-server" {
		t.Fatalf("unexpected port checks: %#v", ports)
	}
}

func TestShellSessionRuntimeViewsRedactSecrets(t *testing.T) {
	id := "shell-redaction-test-" + time.Now().UTC().Format("150405.000000000")
	now := time.Now().UTC()
	s := &shellSession{
		ID: id, Command: "scanner --token command-secret", Dir: t.TempDir(), PID: 999, StartedAt: now,
		notify: make(chan struct{}, 1), Writes: []shellSessionWrite{{At: now, Text: "password=stdin-secret"}},
	}
	s.output.write("Authorization: Bearer output-secret\nstatus: ready\n")
	shellSessions.mu.Lock()
	shellSessions.sessions[id] = s
	shellSessions.mu.Unlock()
	defer func() {
		shellSessions.mu.Lock()
		delete(shellSessions.sessions, id)
		shellSessions.mu.Unlock()
	}()

	read, err := (&ShellReadTool{}).Call(context.Background(), `{"id":"`+id+`"}`, models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	status, err := (&ShellStatusTool{}).Call(context.Background(), `{"id":"`+id+`"}`, models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	combined := read + "\n" + status
	for _, secret := range []string{"command-secret", "stdin-secret", "output-secret"} {
		if strings.Contains(combined, secret) {
			t.Fatalf("shell runtime view leaked %q: %s", secret, combined)
		}
	}
	if !strings.Contains(combined, "status: ready") || !strings.Contains(combined, "REDACTED") {
		t.Fatalf("shell runtime redaction lost useful output or marker: %s", combined)
	}
}

func TestShellSessionToolsEnforceTaskOwner(t *testing.T) {
	now := time.Now().UTC()
	a := &shellSession{ID: "shell-owner-a", Owner: "thread-a", Command: "a", StartedAt: now, notify: make(chan struct{}, 1)}
	b := &shellSession{ID: "shell-owner-b", Owner: "thread-b", Command: "b", StartedAt: now, notify: make(chan struct{}, 1)}
	a.output.write("a-output")
	b.output.write("b-output")
	shellSessions.mu.Lock()
	shellSessions.sessions[a.ID], shellSessions.sessions[b.ID] = a, b
	shellSessions.mu.Unlock()
	defer func() {
		shellSessions.mu.Lock()
		delete(shellSessions.sessions, a.ID)
		delete(shellSessions.sessions, b.ID)
		shellSessions.mu.Unlock()
	}()
	if _, err := (&ShellReadTool{Owner: "thread-a"}).Call(context.Background(), `{"id":"shell-owner-b"}`, models.Scope{}); err == nil {
		t.Fatal("cross-task shell session read was accepted")
	}
	out, err := (&ShellListTool{Owner: "thread-a"}).Call(context.Background(), `{}`, models.Scope{})
	if err != nil || !strings.Contains(out, "shell-owner-a") || strings.Contains(out, "shell-owner-b") {
		t.Fatalf("shell session list crossed owner boundary: out=%s err=%v", out, err)
	}
}

func TestShellSessionArchivesOutputToLogFile(t *testing.T) {
	root := t.TempDir()
	command := `printf 'shell-log-ok\n'`
	if runtime.GOOS == "windows" {
		command = `Write-Output shell-log-ok`
	}
	start := &ShellStartTool{workspaceTool{Root: root}}
	body, _ := json.Marshal(map[string]any{"command": command})
	out, err := start.Call(context.Background(), string(body), models.Scope{})
	if err != nil {
		t.Fatalf("start: %v\n%s", err, out)
	}
	var started map[string]any
	if err := json.Unmarshal([]byte(out), &started); err != nil {
		t.Fatalf("decode start: %v\n%s", err, out)
	}
	id, _ := started["id"].(string)
	logPath, _ := started["log_path"].(string)
	if id == "" || logPath == "" {
		t.Fatalf("expected id and log path: %#v", started)
	}
	wait := &ShellWaitTool{}
	waitOut, err := wait.Call(context.Background(), `{"id":"`+id+`","timeout_ms":5000}`, models.Scope{})
	if err != nil {
		t.Fatalf("wait: %v\n%s", err, waitOut)
	}
	if !strings.Contains(waitOut, `"log_path":`) {
		t.Fatalf("wait output missing log_path: %s", waitOut)
	}
	logBytes, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(logPath)))
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if !strings.Contains(string(logBytes), "shell-log-ok") {
		t.Fatalf("expected command output in log, got:\n%s", string(logBytes))
	}
	_, _ = (&ShellRemoveTool{}).Call(context.Background(), `{"id":"`+id+`","force":true}`, models.Scope{})
}

func TestShellSessionManagerBoundsActiveAndRetainedSessions(t *testing.T) {
	old := shellSessions
	shellSessions = newShellSessionManager()
	defer func() { shellSessions = old }()
	for i := 0; i < maxActiveShellSessions; i++ {
		id := fmt.Sprintf("active-%d", i)
		shellSessions.sessions[id] = &shellSession{ID: id, StartedAt: time.Now().Add(time.Duration(i) * time.Second)}
	}
	if err := reserveShellSessionStart(); err == nil || !strings.Contains(err.Error(), "active") {
		t.Fatalf("active session limit was not enforced: %v", err)
	}
	for _, session := range shellSessions.sessions {
		session.Done = true
	}
	for i := len(shellSessions.sessions); i < maxRetainedShellSessions; i++ {
		id := fmt.Sprintf("done-%d", i)
		shellSessions.sessions[id] = &shellSession{ID: id, Done: true, StartedAt: time.Now().Add(time.Duration(i) * time.Second)}
	}
	if err := reserveShellSessionStart(); err != nil {
		t.Fatalf("completed session eviction failed: %v", err)
	}
	releaseShellSessionStart()
	if len(shellSessions.sessions) >= maxRetainedShellSessions {
		t.Fatalf("completed sessions were not evicted: %d", len(shellSessions.sessions))
	}
}

func TestShellLogIsPrivateRedactedAndBounded(t *testing.T) {
	root := t.TempDir()
	tool := &ShellStartTool{workspaceTool{Root: root}}
	_, file, err := tool.createShellLog("shell-log-security")
	if err != nil {
		t.Fatal(err)
	}
	s := &shellSession{logFile: file, logBytes: maxShellLogBytes - 64}
	s.writeOutput("Authorization: Bearer log-secret\n" + strings.Repeat("x", 512))
	s.closeLog()
	body, err := os.ReadFile(filepath.Join(root, ".agent", "xbai", "shell-logs", "shell-log-security.log"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "log-secret") || !strings.Contains(string(body), "truncated") || len(body) > 64 {
		t.Fatalf("unsafe or unbounded shell log: bytes=%d body=%q", len(body), body)
	}
}

func TestWaitForTCPPortDetectsDelayedListener(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().(*net.TCPAddr)
	port := addr.Port
	if err := ln.Close(); err != nil {
		t.Fatal(err)
	}

	ready := make(chan struct{})
	go func() {
		time.Sleep(50 * time.Millisecond)
		ln, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(port))
		if err != nil {
			close(ready)
			return
		}
		defer ln.Close()
		close(ready)
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()
	<-ready
	got := waitForTCPPort("127.0.0.1", port, time.Second)
	if got["open"] != true {
		t.Fatalf("expected delayed port to open, got %#v", got)
	}
	if got["duration_ms"].(int64) < 0 {
		t.Fatalf("expected duration, got %#v", got)
	}
}

func TestMergeCommandEnvOverridesAndAdds(t *testing.T) {
	t.Setenv("XBAI_INHERITED_TOKEN", "must-not-be-inherited")
	env := mergeCommandEnv(map[string]string{"PATH": "custom-path", "XBAI_TEST_ENV": "yes"})
	seen := map[string]string{}
	for _, item := range env {
		k, v, ok := strings.Cut(item, "=")
		if ok {
			seen[strings.ToUpper(k)] = v
		}
	}
	if seen["PATH"] != "custom-path" {
		t.Fatalf("expected PATH override, got %#v", seen["PATH"])
	}
	if seen["XBAI_TEST_ENV"] != "yes" {
		t.Fatalf("expected added env var, got %#v", seen["XBAI_TEST_ENV"])
	}
	if _, ok := seen["XBAI_INHERITED_TOKEN"]; ok {
		t.Fatalf("inherited credential-like environment variable leaked: %#v", seen)
	}
	if len(mergeCommandEnv(nil)) == 0 {
		t.Fatal("commands with no explicit environment must still receive a filtered environment")
	}
}
