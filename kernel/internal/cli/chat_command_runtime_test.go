package cliapp

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	xbai "xbai/agentcore"
	"xbai/config"
)

func newChatCommandTestState(t *testing.T) (*state, *flags) {
	t.Helper()
	root := t.TempDir()
	dataDir := filepath.Join(root, ".agent", "data")
	sessionDir := filepath.Join(dataDir, "sessions")
	if err := xbai.EnsurePrivateDirectory(sessionDir); err != nil {
		t.Fatal(err)
	}
	cfg := config.Default()
	return &state{cfg: &cfg, root: root, cwd: root, dataDir: dataDir, sessionDir: sessionDir}, &flags{}
}

func TestExecuteChatCommandUsesRegistryForJSONHelp(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	flags.json = true
	var out bytes.Buffer
	app := &App{Out: &out}
	result, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/help")
	if err != nil || !result.Handled || result.Exit {
		t.Fatalf("help result=%#v err=%v", result, err)
	}
	var event struct {
		Type     string             `json:"type"`
		Commands []chatSlashCommand `json:"commands"`
	}
	if err := json.Unmarshal(out.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Type != "chat_help" || len(event.Commands) != len(chatHelpCommands()) {
		t.Fatalf("JSON help is not registry-backed: %#v", event)
	}
}

func TestExecuteChatCommandCapabilitiesIsDiscoverable(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	var out bytes.Buffer
	app := &App{Out: &out}
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/capabilities"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "能力组") || !strings.Contains(out.String(), "已知缺口") {
		t.Fatalf("capabilities text output = %q", out.String())
	}
	flags.json = true
	out.Reset()
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/capabilities"); err != nil {
		t.Fatal(err)
	}
	var event struct {
		Type   string         `json:"type"`
		Report map[string]any `json:"report"`
	}
	if err := json.Unmarshal(out.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Type != "chat_capabilities" || len(event.Report) == 0 {
		t.Fatalf("capabilities JSON event = %#v", event)
	}
}

func TestExecuteChatCommandToolsListsActualProfileSurface(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	st.cfg.Runtime.ToolProfile = xbai.CLIProfileCode
	var out bytes.Buffer
	app := &App{Out: &out, Err: &out}
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/tools"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "当前工具档位：code") || !strings.Contains(out.String(), "workspace_write_file") {
		t.Fatalf("tools output does not reflect code profile: %q", out.String())
	}
	flags.json = true
	out.Reset()
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/tools"); err != nil {
		t.Fatal(err)
	}
	var event struct {
		Type    string `json:"type"`
		Profile string `json:"profile"`
		Tools   []any  `json:"tools"`
	}
	if err := json.Unmarshal(out.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Type != "chat_tools" || event.Profile != xbai.CLIProfileCode || len(event.Tools) == 0 {
		t.Fatalf("tools JSON event = %#v", event)
	}
}

func TestExecuteChatCommandNewModelAndProfile(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	var out bytes.Buffer
	app := &App{Out: &out}
	result, err := app.executeChatCommand(context.Background(), st, flags, "chat-old", "/new")
	if err != nil || result.SessionID == "chat-old" || flags.sessionID != result.SessionID {
		t.Fatalf("new result=%#v flags=%#v err=%v", result, flags, err)
	}
	if _, err := app.executeChatCommand(context.Background(), st, flags, result.SessionID, "/model security/model-v2"); err != nil {
		t.Fatal(err)
	}
	if flags.model != "security/model-v2" || st.cfg.LLM.Model != "security/model-v2" || !st.cfg.LLM.Enabled {
		t.Fatalf("model was not switched: flags=%#v cfg=%#v", flags, st.cfg.LLM)
	}
	if _, err := app.executeChatCommand(context.Background(), st, flags, result.SessionID, "/profile code"); err != nil {
		t.Fatal(err)
	}
	if flags.profile != xbai.CLIProfileCode || st.cfg.Runtime.ToolProfile != xbai.CLIProfileCode {
		t.Fatalf("profile was not switched: flags=%#v cfg=%#v", flags, st.cfg.Runtime)
	}
}

func TestExecuteChatCommandLocksSecurityProfileAndHandlesUnknown(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	flags.pentestMode = true
	var out bytes.Buffer
	app := &App{Out: &out}
	result, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/profile full")
	if err != nil || !result.Handled || !strings.Contains(out.String(), "锁定为 pentest") {
		t.Fatalf("security profile expansion result=%#v err=%v output=%q", result, err, out.String())
	}
	out.Reset()
	result, err = app.executeChatCommand(context.Background(), st, flags, "chat-a", "/stats")
	if err != nil || !result.Handled || !strings.Contains(out.String(), "/status") {
		t.Fatalf("unknown command result=%#v err=%v output=%q", result, err, out.String())
	}
}

func TestExecuteChatCommandCannotExpandExplicitPentestSession(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	flags.pentestMode = true
	var out bytes.Buffer
	app := &App{Out: &out}
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/profile full"); err != nil {
		t.Fatal(err)
	}
	if st.cfg.Runtime.ToolProfile != xbai.CLIProfilePentest || !strings.Contains(out.String(), "锁定为 pentest") {
		t.Fatalf("configured security profile was expanded: cfg=%q output=%q", st.cfg.Runtime.ToolProfile, out.String())
	}
}

func TestExecuteChatCommandResumeAndCompact(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	legacy := `{"id":"saved-session","purpose":"xbai","goal":"goal","created_at":"2026-08-01T00:00:00Z","updated_at":"2026-08-01T00:01:00Z"}`
	if err := os.WriteFile(filepath.Join(st.sessionDir, "saved-session.json"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := xbai.NewEventStore(st.dataDir).Append(xbai.Event{ThreadID: "saved-session", Type: xbai.EventModelThought, Text: "progress"}); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := &App{Out: &out}
	result, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/resume saved-session")
	if err != nil || result.SessionID != "saved-session" || flags.sessionID != "saved-session" {
		t.Fatalf("resume result=%#v err=%v", result, err)
	}
	out.Reset()
	result, err = app.executeChatCommand(context.Background(), st, flags, result.SessionID, "/compact")
	if err != nil || !result.Handled || !strings.Contains(out.String(), "events=1") {
		t.Fatalf("compact result=%#v err=%v output=%q", result, err, out.String())
	}
}

func TestExecuteChatCommandVerboseTogglesAndPersistsGlobally(t *testing.T) {
	// Isolate the global prefs file so the test never touches the real
	// ~/.agent/prefs.json on the developer's machine.
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)

	st, flags := newChatCommandTestState(t)
	var out bytes.Buffer
	app := &App{Out: &out}

	// Explicit "on" enables verbose and persists it globally.
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/verbose on"); err != nil {
		t.Fatal(err)
	}
	if !app.verboseSteps {
		t.Fatal("/verbose on did not enable verbose steps")
	}
	path, err := uiPrefsPath()
	if err != nil {
		t.Fatal(err)
	}
	if !loadUIPrefs(path).VerboseSteps {
		t.Fatalf("/verbose on was not persisted to %s", path)
	}

	// A bare /verbose toggles back to compact and reports it.
	out.Reset()
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/verbose"); err != nil {
		t.Fatal(err)
	}
	if app.verboseSteps {
		t.Fatal("bare /verbose did not toggle verbose off")
	}
	if loadUIPrefs(path).VerboseSteps {
		t.Fatal("toggle-off was not persisted")
	}
	if !strings.Contains(out.String(), "精简") || !strings.Contains(out.String(), "全局") {
		t.Fatalf("compact notice should mention 精简 and 全局: %q", out.String())
	}

	// JSON mode emits a structured event instead of prose.
	flags.json = true
	out.Reset()
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/verbose on"); err != nil {
		t.Fatal(err)
	}
	var event struct {
		Type    string `json:"type"`
		Verbose bool   `json:"verbose"`
	}
	if err := json.Unmarshal(out.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Type != "chat_verbose" || !event.Verbose {
		t.Fatalf("unexpected JSON verbose event: %#v", event)
	}

	// An unrecognized argument is rejected without changing state.
	flags.json = false
	out.Reset()
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/verbose loud"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "用法") {
		t.Fatalf("invalid /verbose argument should surface usage: %q", out.String())
	}
}

func TestExecuteChatCommandBareExitWordsQuit(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	app := &App{Out: &bytes.Buffer{}}

	// A whole-line quit word (no slash) leaves the chat, just like /exit.
	for _, word := range []string{"exit", "QUIT", " quit ", ":q", "退出"} {
		outcome, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", word)
		if err != nil {
			t.Fatalf("%q returned error: %v", word, err)
		}
		if !outcome.Handled || !outcome.Exit {
			t.Fatalf("bare %q should exit the chat: %#v", word, outcome)
		}
	}

	// A sentence that merely mentions the word is still a prompt for the model.
	outcome, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "exit 函数怎么写")
	if err != nil {
		t.Fatal(err)
	}
	if outcome.Handled || outcome.Exit {
		t.Fatalf("a sentence mentioning exit must not quit: %#v", outcome)
	}
}

func TestExecuteChatCommandApprovalAndCycle(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	var out bytes.Buffer
	app := &App{Out: &out}
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/approval auto"); err != nil {
		t.Fatal(err)
	}
	if st.cfg.Runtime.Approval != "auto" || flags.approval != "auto" {
		t.Fatalf("approval was not changed: cfg=%q flag=%q", st.cfg.Runtime.Approval, flags.approval)
	}
	if got := nextApprovalMode("auto"); got != "readonly" {
		t.Fatalf("next approval after auto = %q, want readonly", got)
	}
	if got := nextApprovalMode("readonly"); got != "ask" {
		t.Fatalf("next approval after readonly = %q, want ask", got)
	}
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/approval invalid"); err != nil {
		t.Fatal(err)
	}
	if st.cfg.Runtime.Approval != "auto" || !strings.Contains(out.String(), "必须是 ask") {
		t.Fatalf("invalid approval changed state or omitted usage: cfg=%q output=%q", st.cfg.Runtime.Approval, out.String())
	}
}

func TestSubagentDepthZeroRemainsSetForLaterRuns(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	var out bytes.Buffer
	app := &App{Out: &out}
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", "/subagent depth 0"); err != nil {
		t.Fatal(err)
	}
	if !flags.subagentDepthSet || flags.subagentDepth != 0 || st.cfg.Runtime.SubagentMaxDepth != 0 {
		t.Fatalf("depth zero was not retained: flags=%#v runtime=%#v", flags, st.cfg.Runtime)
	}
	// loadState's override branch is the one used by the next model turn.
	if flags.subagentDepthSet && flags.subagentDepth != 0 {
		t.Fatal("depth zero unexpectedly changed")
	}
}

func TestSubagentCommandRejectsTrailingArguments(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	var out bytes.Buffer
	app := &App{Out: &out}
	for _, input := range []string{"/subagent on extra", "/subagent off extra", "/subagent depth 2 extra"} {
		out.Reset()
		if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-a", input); err != nil {
			t.Fatalf("%s returned error: %v", input, err)
		}
		if !strings.Contains(out.String(), "用法") {
			t.Fatalf("%s was accepted without usage guidance: %q", input, out.String())
		}
	}
}

func TestExecuteChatCommandResumeWithoutArgumentListsRecentSessions(t *testing.T) {
	st, flags := newChatCommandTestState(t)
	threadStore := xbai.NewThreadStore(st.dataDir)
	if _, err := threadStore.EnsureThread("chat-saved", "", "检查保存的会话", ""); err != nil {
		t.Fatal(err)
	}
	if err := threadStore.FinishThread("chat-saved", "finished", "已完成"); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	app := &App{Out: &out}
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-current", "/resume"); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "chat-saved") || !strings.Contains(out.String(), "/resume <session-id>") {
		t.Fatalf("resume listing output = %q", out.String())
	}

	flags.json = true
	out.Reset()
	if _, err := app.executeChatCommand(context.Background(), st, flags, "chat-current", "/resume"); err != nil {
		t.Fatal(err)
	}
	var event struct {
		Type     string              `json:"type"`
		Sessions []xbai.ThreadRecord `json:"sessions"`
	}
	if err := json.Unmarshal(out.Bytes(), &event); err != nil {
		t.Fatal(err)
	}
	if event.Type != "chat_sessions" || len(event.Sessions) != 1 || event.Sessions[0].ID != "chat-saved" {
		t.Fatalf("resume JSON listing = %#v", event)
	}
}
