package cliapp

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xbai/config"
)

func TestRootCommandUsesXBaiBrandAndVersion(t *testing.T) {
	var out, errOut bytes.Buffer
	cmd := NewCommand(strings.NewReader(""), &out, &errOut)
	if cmd.Use != "x-bai [prompt]" {
		t.Fatalf("unexpected root command use: %q", cmd.Use)
	}
	if cmd.RunE == nil {
		t.Fatal("x-bai without a subcommand must enter interactive chat")
	}
	cmd.SetArgs([]string{"--version"})
	if err := cmd.Execute(); err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(out.String()); got != "x-bai 0.1.0" {
		t.Fatalf("unexpected version output: %q; stderr=%q", got, errOut.String())
	}
}

func TestChatBannerShowsBrandRuntimeAndSanitizesControls(t *testing.T) {
	cfg := config.Default()
	cfg.LLM.Provider = "claude"
	cfg.LLM.Model = "security-model\n\x1b[31m"
	cfg.Runtime.ToolProfile = "pentest"
	cfg.Runtime.Approval = "ask"
	banner := formatChatBanner(&state{cfg: &cfg, root: `F:\labs\target`}, "chat-123")
	for _, want := range []string{"x-bai", "claude/security-model[31m", `F:\labs\target`, "pentest", "approval ask", "chat-123", "/help"} {
		if !strings.Contains(banner, want) {
			t.Fatalf("banner missing %q:\n%s", want, banner)
		}
	}
	if strings.ContainsRune(banner, '\x1b') {
		t.Fatalf("banner retained terminal escape: %q", banner)
	}
}

func TestRootCommandDefaultsToBrandedInteractiveChat(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/fixture\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	var out, errOut bytes.Buffer
	cmd := NewCommand(strings.NewReader("/status\n/exit\n"), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", root, "--no-mcp"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("interactive root failed: %v; stderr=%q", err, errOut.String())
	}
	text := out.String()
	if strings.Count(text, "x-bai · 渗透测试与代码审计 CLI") != 2 {
		t.Fatalf("startup and /status should both show the x-bai banner:\n%s", text)
	}
	if !strings.Contains(text, "x-bai > ") {
		t.Fatalf("branded prompt missing:\n%s", text)
	}
}

func TestJSONChatControlCommandsRemainJSONL(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/fixture\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	var out, errOut bytes.Buffer
	cmd := NewCommand(strings.NewReader("/status\n/session\n/help\n/exit\n"), &out, &errOut)
	cmd.SetArgs([]string{"--cwd", root, "--no-mcp", "--json", "chat"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("JSON chat failed: %v; stderr=%q", err, errOut.String())
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("JSON chat emitted %d lines, want 3:\n%s", len(lines), out.String())
	}
	wantTypes := []string{"chat_status", "chat_session", "chat_help"}
	for i, line := range lines {
		var event map[string]any
		if err := json.Unmarshal([]byte(line), &event); err != nil {
			t.Fatalf("line %d is not JSON: %q: %v", i+1, line, err)
		}
		if event["type"] != wantTypes[i] || event["product"] != ProductName {
			t.Fatalf("unexpected JSON control event %d: %#v", i+1, event)
		}
	}
}

func TestChatPipeSharesBufferedInputWithApprovalPrompts(t *testing.T) {
	workspace := t.TempDir()
	home := t.TempDir()
	configPath := filepath.Join(workspace, "config.yaml")
	serverCalls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		serverCalls++
		w.Header().Set("Content-Type", "application/json")
		if serverCalls == 1 {
			_, _ = w.Write([]byte(`{"model":"ask-model","choices":[{"message":{"role":"assistant","tool_calls":[{"id":"write-1","type":"function","function":{"name":"workspace_write_file","arguments":"{\"path\":\"approved.txt\",\"content\":\"approved\"}"}}]}}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"model":"ask-model","choices":[{"message":{"role":"assistant","content":"写入成功"}}]}`))
	}))
	defer server.Close()
	configBody := strings.ReplaceAll(`
llm:
  enabled: true
  stream: false
  base_url: PLACEHOLDER
  model: ask-model
  max_steps: 3
runtime:
  approval: ask
  tool_profile: minimal
  self_review: false
  telemetry: false
memory:
  dir: ""
`, "PLACEHOLDER", server.URL)
	if err := os.WriteFile(configPath, []byte(configBody), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	// The prompt, approval answer, and next slash command are deliberately in
	// one input stream. A second bufio.Reader would often consume the answer or
	// the command while buffering the first prompt.
	input := strings.NewReader("写入文件\ny\n/exit\n")
	var out, errOut strings.Builder
	cmd := NewCommand(input, &out, &errOut)
	cmd.SetArgs([]string{"--cwd", workspace, "--config", configPath, "chat"})
	if err := cmd.Execute(); err != nil {
		t.Fatalf("chat with approval failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if serverCalls != 2 || !strings.Contains(out.String(), "写入成功") {
		t.Fatalf("approval input was not consumed correctly: calls=%d output=%q", serverCalls, out.String())
	}
	if body, err := os.ReadFile(filepath.Join(workspace, "approved.txt")); err != nil || string(body) != "approved" {
		t.Fatalf("approved file missing/content wrong: %q err=%v", body, err)
	}
}

func TestNewInteractiveSessionDoesNotTreatFirstTurnAsResume(t *testing.T) {
	for _, explicitSession := range []string{"", "fresh-session"} {
		t.Run(explicitSession, func(t *testing.T) {
			root := t.TempDir()
			home := t.TempDir()
			if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/fixture\n\ngo 1.22\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)

			var out, errOut bytes.Buffer
			cmd := NewCommand(strings.NewReader("hello\n"), &out, &errOut)
			args := []string{"--cwd", root, "--no-mcp"}
			if explicitSession != "" {
				args = append(args, "--session", explicitSession)
			}
			cmd.SetArgs(args)
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), "LLM is disabled or incomplete") {
				t.Fatalf("first turn reached unexpected result: err=%v stdout=%q stderr=%q", err, out.String(), errOut.String())
			}
			if strings.Contains(err.Error(), "not found") {
				t.Fatalf("new chat was incorrectly treated as resume: %v", err)
			}
		})
	}
}

func TestLegacySessionRemainsListableAndInspectable(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/fixture\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	sessionDir := filepath.Join(root, ".agent", "data", "sessions")
	if err := os.MkdirAll(sessionDir, 0o700); err != nil {
		t.Fatal(err)
	}
	legacy := `{"id":"legacy-session-1","purpose":"xbai","goal":"legacy goal","final":"legacy result","messages":[{"role":"user","content":"legacy goal"},{"role":"assistant","content":"legacy result"}],"created_at":"2026-08-01T00:00:00Z","updated_at":"2026-08-01T00:01:00Z"}`
	if err := os.WriteFile(filepath.Join(sessionDir, "legacy-session-1.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}

	var listOut, listErr bytes.Buffer
	listCmd := NewCommand(strings.NewReader(""), &listOut, &listErr)
	listCmd.SetArgs([]string{"--cwd", root, "--no-mcp", "--json", "sessions"})
	if err := listCmd.Execute(); err != nil {
		t.Fatalf("list legacy session: %v; stderr=%q", err, listErr.String())
	}
	var rows []map[string]any
	if err := json.Unmarshal(listOut.Bytes(), &rows); err != nil {
		t.Fatalf("decode sessions: %v\n%s", err, listOut.String())
	}
	if len(rows) != 1 || rows[0]["id"] != "legacy-session-1" || rows[0]["title"] != "legacy goal" {
		t.Fatalf("legacy session missing from list: %#v", rows)
	}

	var inspectOut, inspectErr bytes.Buffer
	inspectCmd := NewCommand(strings.NewReader(""), &inspectOut, &inspectErr)
	inspectCmd.SetArgs([]string{"--cwd", root, "--no-mcp", "--json", "inspect", "legacy-session-1"})
	if err := inspectCmd.Execute(); err != nil {
		t.Fatalf("inspect legacy session: %v; stderr=%q", err, inspectErr.String())
	}
	var inspected map[string]any
	if err := json.Unmarshal(inspectOut.Bytes(), &inspected); err != nil {
		t.Fatalf("decode inspect: %v\n%s", err, inspectOut.String())
	}
	thread, _ := inspected["thread"].(map[string]any)
	if thread["id"] != "legacy-session-1" || thread["goal"] != "legacy goal" {
		t.Fatalf("legacy inspect lost session content: %#v", inspected)
	}
}

func TestInteractiveChatRejectsNonCanonicalSessionBeforeBanner(t *testing.T) {
	root := t.TempDir()
	home := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.test/fixture\n\ngo 1.22\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, id := range []string{"foo/bar", "foo:bar", "foo..bar"} {
		t.Run(id, func(t *testing.T) {
			var out, errOut bytes.Buffer
			cmd := NewCommand(strings.NewReader("/exit\n"), &out, &errOut)
			cmd.SetArgs([]string{"--cwd", root, "--no-mcp", "--session", id, "chat"})
			err := cmd.Execute()
			if err == nil || !strings.Contains(err.Error(), "invalid session id") {
				t.Fatalf("invalid session %q result: err=%v stdout=%q stderr=%q", id, err, out.String(), errOut.String())
			}
			if strings.Contains(out.String(), "x-bai ·") {
				t.Fatalf("invalid id reached branded session banner: %s", out.String())
			}
		})
	}
}
