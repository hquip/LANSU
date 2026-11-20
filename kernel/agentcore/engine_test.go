package agentcore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xbai/config"
	agentloop "xbai/harness"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

func TestRunSkipsWhenLLMDisabled(t *testing.T) {
	res := Engine{}.Run(context.Background(), Request{
		LLM:          config.LLMConfig{Enabled: false},
		SystemPrompt: "system",
		Goal:         "goal",
	})
	if !res.Skipped {
		t.Fatalf("expected skipped result")
	}
	if !strings.Contains(res.Reason, "llm") {
		t.Fatalf("expected llm reason, got %q", res.Reason)
	}
}

func TestValidateSessionIDIsStableAndCrossPlatform(t *testing.T) {
	for _, id := range []string{"chat-123", "audit_2026.08", "A1", "_legacy", "-legacy", ".legacy"} {
		if err := ValidateSessionID(id); err != nil {
			t.Fatalf("valid id %q rejected: %v", id, err)
		}
	}
	for _, id := range []string{"", "foo/bar", `foo\bar`, "foo:bar", "foo..bar", "with space", "会话", strings.Repeat("a", 129)} {
		if err := ValidateSessionID(id); err == nil {
			t.Fatalf("invalid id %q accepted", id)
		}
	}
}

func stubFinalProvider(text string) llm.Provider {
	return llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		return &llm.Turn{Content: text, Model: "stub"}, nil
	})
}

type engineStreamingProvider struct{}

func (engineStreamingProvider) Complete(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
	return &llm.Turn{Content: "fallback"}, nil
}

func (engineStreamingProvider) CompleteStream(_ context.Context, _ []llm.ChatMessage, _ []llm.ToolSpec, emit func(llm.StreamDelta)) (*llm.Turn, error) {
	emit(llm.StreamDelta{Content: "one"})
	emit(llm.StreamDelta{Content: " two"})
	return &llm.Turn{Content: "one two"}, nil
}

func TestEngineForwardsButDoesNotPersistTokenDeltas(t *testing.T) {
	var emitted []agentloop.Step
	res := Engine{}.Run(context.Background(), Request{
		LLM: config.LLMConfig{Enabled: true, Stream: true, Model: "stub"}, Provider: engineStreamingProvider{},
		SystemPrompt: "system", Goal: "goal", DataDir: t.TempDir(),
		Emit: func(step agentloop.Step) { emitted = append(emitted, step) },
	})
	if res.Err != nil {
		t.Fatal(res.Err)
	}
	deltas := 0
	for _, step := range emitted {
		if step.Kind == agentloop.StepDelta {
			deltas++
		}
	}
	if deltas != 2 {
		t.Fatalf("emitted deltas=%d, want 2", deltas)
	}
	for _, step := range res.Steps {
		if step.Kind == agentloop.StepDelta {
			t.Fatalf("token delta persisted in result: %#v", res.Steps)
		}
	}
}

func TestRunValidatesPromptAndGoal(t *testing.T) {
	base := config.LLMConfig{Enabled: true, BaseURL: "http://127.0.0.1:1/v1", Model: "test"}
	res := Engine{}.Run(context.Background(), Request{LLM: base, Goal: "goal"})
	if res.Err == nil || !strings.Contains(res.Err.Error(), "system prompt") {
		t.Fatalf("expected system prompt error, got %v", res.Err)
	}
	res = Engine{}.Run(context.Background(), Request{LLM: base, SystemPrompt: "system"})
	if res.Err == nil || !strings.Contains(res.Err.Error(), "goal") {
		t.Fatalf("expected goal error, got %v", res.Err)
	}
}

func TestRunSanitizesSessionIDBeforePersistence(t *testing.T) {
	root := t.TempDir()
	sessionDir := t.TempDir()
	result := Engine{}.Run(context.Background(), Request{
		LLM:          config.LLMConfig{Enabled: true, BaseURL: "http://127.0.0.1:1/v1", Model: "test"},
		SystemPrompt: "system", Goal: "goal", SessionID: `../unsafe\\id`,
		DataDir: root, SessionDir: sessionDir,
		Provider: stubFinalProvider("done"),
	})
	if result.SessionID == "../unsafe\\id" || strings.ContainsAny(result.SessionID, `/\\`) {
		t.Fatalf("session id was not sanitized: %q", result.SessionID)
	}
	if _, err := os.Stat(filepath.Join(sessionDir, result.SessionID+".json")); err != nil {
		t.Fatalf("sanitized session record missing: %v", err)
	}
}

func TestSaveSessionRedactsTrafficCommandAndTranscriptSecrets(t *testing.T) {
	dir := t.TempDir()
	req := Request{
		SessionDir: dir, SessionID: "redacted-session",
		Goal:         "Authorization: Bearer goal-secret",
		SystemPrompt: "password=system-secret",
	}
	res := Result{
		Final: "Set-Cookie: sid=final-secret",
		Err:   errors.New("token=error-secret"),
		Steps: []Step{{
			Tool: "http_analyze", Args: `{"raw_request":"Cookie: sid=args-secret"}`,
			Text: "Authorization: Bearer result-secret",
		}},
		Transcript: []llm.ChatMessage{{
			Role: "assistant", Content: "password=message-secret",
			ToolCalls: []llm.ToolCall{{Name: "workspace_run_command", Arguments: `{"stdin":"stdin-secret","argv":["scan","--token","argv-secret"]}`}},
		}},
	}
	if err := saveSession(req, res); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(filepath.Join(dir, "redacted-session.json"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(body)
	for _, secret := range []string{"goal-secret", "system-secret", "final-secret", "error-secret", "args-secret", "result-secret", "message-secret", "stdin-secret", "argv-secret"} {
		if strings.Contains(text, secret) {
			t.Fatalf("session record leaked %q: %s", secret, text)
		}
	}
	if !strings.Contains(text, "[REDACTED]") {
		t.Fatalf("session record did not retain redaction markers: %s", text)
	}
}

func TestRunSurfacesFinalSessionPersistenceFailure(t *testing.T) {
	root := t.TempDir()
	blockedSessionDir := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(blockedSessionDir, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	res := Engine{}.Run(context.Background(), Request{
		LLM: config.LLMConfig{Enabled: true, Model: "stub"}, Provider: stubFinalProvider("done"),
		SystemPrompt: "system", Goal: "goal", DataDir: filepath.Join(root, "data"),
		SessionDir: blockedSessionDir, SessionID: "persist-failure",
	})
	if res.Final != "done" || res.Err == nil || !strings.Contains(res.Err.Error(), "save session") {
		t.Fatalf("result=%#v, want final plus persistence error", res)
	}
}

func TestRunStopsWhenRecorderCannotInitialize(t *testing.T) {
	root := t.TempDir()
	blockedDataDir := filepath.Join(root, "not-a-directory")
	if err := os.WriteFile(blockedDataDir, []byte("file"), 0o600); err != nil {
		t.Fatal(err)
	}
	providerCalled := false
	res := Engine{}.Run(context.Background(), Request{
		LLM: config.LLMConfig{Enabled: true, Model: "stub"},
		Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
			providerCalled = true
			return &llm.Turn{Content: "done"}, nil
		}),
		SystemPrompt: "system", Goal: "goal", DataDir: blockedDataDir, SessionID: "recorder-failure",
	})
	if res.Err == nil || !strings.Contains(res.Err.Error(), "initialize run recorder") || providerCalled {
		t.Fatalf("result=%#v providerCalled=%v", res, providerCalled)
	}
}

func TestRunSurfacesRecorderFinishFailure(t *testing.T) {
	root := filepath.Join(t.TempDir(), "data")
	provider := llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		if err := os.WriteFile(filepath.Join(root, "rollouts"), []byte("blocks recorder directory"), 0o600); err != nil {
			t.Fatal(err)
		}
		return &llm.Turn{Content: "done"}, nil
	})
	res := Engine{}.Run(context.Background(), Request{
		LLM: config.LLMConfig{Enabled: true, Model: "stub"}, Provider: provider,
		SystemPrompt: "system", Goal: "goal", DataDir: root, SessionID: "finish-failure",
	})
	if res.Final != "done" || res.Err == nil || !strings.Contains(res.Err.Error(), "finish run recorder") {
		t.Fatalf("result=%#v, want final plus recorder finish error", res)
	}
}

func TestRunPersistsTranscriptAndResumesIt(t *testing.T) {
	root := t.TempDir()
	sessionDir := filepath.Join(root, "sessions")
	workspace := filepath.Join(root, "workspace")
	if err := os.MkdirAll(workspace, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(workspace, "note.txt"), []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	reg := agentloop.NewRegistry()
	if err := RegisterCLIWorkspaceTools(reg, workspace, CLIProfileMinimal); err != nil {
		t.Fatal(err)
	}
	first := llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		return &llm.Turn{Content: "read", ToolCalls: []llm.ToolCall{{ID: "call-1", Name: "workspace_read_file", Arguments: `{"path":"note.txt"}`}}}, nil
	})
	firstResult := Engine{}.Run(context.Background(), Request{
		LLM: config.LLMConfig{Enabled: true, Model: "stub", MaxSteps: 1}, Provider: first,
		SystemPrompt: "system", Goal: "read note", Tools: reg, MaxSteps: 1,
		SessionID: "resume-test", DataDir: root, SessionDir: sessionDir,
	})
	if firstResult.Err == nil || firstResult.SessionID != "resume-test" {
		t.Fatalf("first result = %#v", firstResult)
	}
	record, err := LoadSession(sessionDir, "resume-test")
	if err != nil {
		t.Fatal(err)
	}
	if len(record.Messages) < 4 {
		t.Fatalf("checkpoint transcript too short: %#v", record.Messages)
	}
	var resumed []llm.ChatMessage
	second := llm.ProviderFunc(func(_ context.Context, messages []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		resumed = messages
		return &llm.Turn{Content: "resumed done"}, nil
	})
	secondResult := Engine{}.Run(context.Background(), Request{
		LLM: config.LLMConfig{Enabled: true, Model: "stub"}, Provider: second,
		SystemPrompt: "new system", Goal: "continue", Tools: reg,
		SessionID: "resume-test", ResumeSessionID: "resume-test", DataDir: root, SessionDir: sessionDir,
	})
	if secondResult.Err != nil {
		t.Fatal(secondResult.Err)
	}
	if len(resumed) < 5 {
		t.Fatalf("resumed transcript too short: %#v", resumed)
	}
	if resumed[0].Role != "system" || !strings.HasPrefix(resumed[0].Content, "new system") {
		t.Fatalf("current system framing not applied: %#v", resumed[0])
	}
	foundTool := false
	foundGoal := false
	for _, message := range resumed {
		if message.Role == "tool" && strings.Contains(message.Content, "hello") {
			foundTool = true
		}
		if message.Role == "user" && strings.Contains(message.Content, "continue") {
			foundGoal = true
		}
	}
	if !foundTool || !foundGoal {
		t.Fatalf("resume lost prior tool or new goal: %#v", resumed)
	}
}

type engineHistoryTool struct{}

func (engineHistoryTool) Active() bool { return false }
func (engineHistoryTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "workspace_read_file", Parameters: map[string]any{"type": "object"}}
}
func (engineHistoryTool) Call(_ context.Context, args string, _ models.Scope) (string, error) {
	var input struct {
		Path string `json:"path"`
	}
	if err := json.Unmarshal([]byte(args), &input); err != nil {
		return "", err
	}
	return "history-result-" + input.Path, nil
}

func TestEngineSessionRetainsFullHistoryWhenWorkingContextCompacts(t *testing.T) {
	root := t.TempDir()
	sessionDir := filepath.Join(root, "sessions")
	reg := agentloop.NewRegistry()
	reg.Register(engineHistoryTool{})
	callCount := 0
	provider := llm.ProviderFunc(func(_ context.Context, _ []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		callCount++
		if callCount <= 28 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{
				ID: fmt.Sprintf("history-call-%d", callCount), Name: "workspace_read_file",
				Arguments: fmt.Sprintf(`{"path":"round-%02d"}`, callCount),
			}}}, nil
		}
		return &llm.Turn{Content: "history complete"}, nil
	})
	result := Engine{}.Run(context.Background(), Request{
		LLM:      config.LLMConfig{Enabled: true, Model: "stub", MaxSteps: 32, MaxContextChars: 700},
		Provider: provider, Tools: reg, Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
			return policy.Decision{Allowed: true}, nil
		}),
		SystemPrompt: "system", Goal: "retain history", SessionID: "full-history", DataDir: root, SessionDir: sessionDir,
	})
	if result.Err != nil || result.Final != "history complete" {
		t.Fatalf("run final=%q err=%v", result.Final, result.Err)
	}
	record, err := LoadSession(sessionDir, "full-history")
	if err != nil {
		t.Fatal(err)
	}
	if len(record.Messages) <= 40 {
		t.Fatalf("session history appears compacted/truncated: %d messages", len(record.Messages))
	}
	joined := ""
	for _, message := range record.Messages {
		joined += message.Content + "\n"
	}
	if !strings.Contains(joined, "history-result-round-01") || !strings.Contains(joined, "history complete") {
		t.Fatalf("full session history lost early or final content: %s", joined)
	}
}

func TestResumedThreadReturnsToRunningAndRecordsNewGoal(t *testing.T) {
	root := t.TempDir()
	store := NewThreadStore(root)
	if _, err := store.EnsureThread("resume-state", "", "first goal", ""); err != nil {
		t.Fatal(err)
	}
	if err := store.FinishThread("resume-state", "finished", "first final"); err != nil {
		t.Fatal(err)
	}
	rec, err := store.EnsureThread("resume-state", "", "second goal", "resume-state")
	if err != nil {
		t.Fatal(err)
	}
	if rec.Status != "running" {
		t.Fatalf("resumed status=%q, want running", rec.Status)
	}
	if len(rec.Messages) < 3 || rec.Messages[len(rec.Messages)-1].Role != "user" || rec.Messages[len(rec.Messages)-1].Content != "second goal" {
		t.Fatalf("resumed messages=%#v", rec.Messages)
	}
}

func TestStateStoresDoNotOverwriteCorruptRecords(t *testing.T) {
	root := t.TempDir()
	threadDir := filepath.Join(root, "threads")
	if err := os.MkdirAll(threadDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(threadDir, "broken.json"), []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := NewThreadStore(root).EnsureThread("broken", "", "new", ""); err == nil {
		t.Fatal("corrupt thread was silently replaced")
	}
	if got, err := os.ReadFile(filepath.Join(threadDir, "broken.json")); err != nil || string(got) != "not-json" {
		t.Fatalf("corrupt thread changed: %q err=%v", got, err)
	}

	graphDir := filepath.Join(root, "graphs")
	if err := os.MkdirAll(graphDir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(graphDir, "broken.json"), []byte("not-json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := NewGraphStore(root).AddEvent("broken", Event{ID: "e1", Type: EventToolResult}); err == nil {
		t.Fatal("corrupt graph was silently replaced")
	}
}

func TestRunDebugStoresEffectivePromptAndGoal(t *testing.T) {
	root := t.TempDir()
	sessionDir := t.TempDir()
	threadID := "thread-effective-debug"
	if err := os.MkdirAll(sessionDir, 0o755); err != nil {
		t.Fatal(err)
	}
	prev := SessionRecord{ID: "prev", Goal: "old goal", Final: "old final"}
	b, _ := json.Marshal(prev)
	if err := os.WriteFile(sessionDir+"/prev.json", b, 0o644); err != nil {
		t.Fatalf("write prior session: %v", err)
	}
	if _, err := NewContextStore(root).Update(threadID, "persistent summary", []string{"persist fact"}, nil, false); err != nil {
		t.Fatalf("write runtime context: %v", err)
	}

	var sawEffectivePrompt, sawEffectiveGoal bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var req struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
		}
		_ = json.Unmarshal(body, &req)
		for _, m := range req.Messages {
			if m.Role == "system" &&
				strings.Contains(m.Content, "[x-bai resume context]") &&
				strings.Contains(m.Content, "old final") &&
				strings.Contains(m.Content, "[x-bai persistent runtime context]") &&
				strings.Contains(m.Content, "persistent summary") {
				sawEffectivePrompt = true
			}
			if m.Role == "user" && strings.Contains(m.Content, "prev") && strings.Contains(m.Content, "new goal") {
				sawEffectiveGoal = true
			}
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "stub",
			"choices": []map[string]any{{
				"message": map[string]any{"role": "assistant", "content": "done"},
			}},
		})
	}))
	defer srv.Close()

	res := Engine{}.Run(context.Background(), Request{
		LLM:             config.LLMConfig{Enabled: true, BaseURL: srv.URL, Model: "stub", TimeoutSeconds: 10},
		SystemPrompt:    "base system",
		Goal:            "new goal",
		DataDir:         root,
		SessionDir:      sessionDir,
		SessionID:       threadID,
		ResumeSessionID: "prev",
	})
	if res.Err != nil {
		t.Fatalf("run: %v", res.Err)
	}
	if res.SessionID != threadID {
		t.Fatalf("session id = %q, want %q", res.SessionID, threadID)
	}
	if !sawEffectivePrompt || !sawEffectiveGoal {
		t.Fatalf("LLM did not receive effective prompt/goal: prompt=%v goal=%v", sawEffectivePrompt, sawEffectiveGoal)
	}
	debug, err := NewDebugStore(root).Read(threadID)
	if err != nil {
		t.Fatalf("read debug: %v", err)
	}
	if !strings.Contains(debug.SystemPrompt, "[x-bai resume context]") ||
		!strings.Contains(debug.SystemPrompt, "old final") ||
		!strings.Contains(debug.SystemPrompt, "[x-bai persistent runtime context]") ||
		!strings.Contains(debug.SystemPrompt, "persistent summary") {
		t.Fatalf("debug prompt missing effective context:\n%s", debug.SystemPrompt)
	}
	if !strings.Contains(debug.Goal, "prev") || !strings.Contains(debug.Goal, "new goal") {
		t.Fatalf("debug goal missing effective resume goal: %q", debug.Goal)
	}
	if len(debug.ModelCalls) == 0 || len(debug.ModelCalls[0].InputMessages) < 2 {
		t.Fatalf("debug model call missing input messages: %#v", debug.ModelCalls)
	}
	input := debug.ModelCalls[0].InputMessages
	if input[0].Role != "system" || !strings.Contains(input[0].Content, "persistent summary") {
		t.Fatalf("debug input system message missing effective context: %#v", input[0])
	}
	if input[1].Role != "user" || !strings.Contains(input[1].Content, "new goal") || !strings.Contains(input[1].Content, "prev") {
		t.Fatalf("debug input user message missing effective goal: %#v", input[1])
	}
}

func TestRunAutomaticallyCompactsContextOnFinish(t *testing.T) {
	root := t.TempDir()
	threadID := "thread-auto-compact"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"model": "stub",
			"choices": []map[string]any{{
				"message": map[string]any{"role": "assistant", "content": "auto compact final"},
			}},
		})
	}))
	defer srv.Close()

	res := Engine{}.Run(context.Background(), Request{
		LLM:          config.LLMConfig{Enabled: true, BaseURL: srv.URL, Model: "stub", TimeoutSeconds: 10},
		SystemPrompt: "system",
		Goal:         "finish and compact",
		DataDir:      root,
		SessionID:    threadID,
	})
	if res.Err != nil {
		t.Fatalf("run: %v", res.Err)
	}
	ctxRec, err := NewContextStore(root).Read(threadID)
	if err != nil {
		t.Fatalf("read auto compact context: %v", err)
	}
	if ctxRec.State == nil || ctxRec.State.CompactedEvents == 0 {
		t.Fatalf("expected auto compact state, got %#v", ctxRec)
	}
	if ctxRec.State.LastFinal != "auto compact final" {
		t.Fatalf("expected final in compacted state, got %#v", ctxRec.State)
	}
	if !strings.Contains(ctxRec.Summary, "Last final: auto compact final") {
		t.Fatalf("expected final in summary, got %q", ctxRec.Summary)
	}
}
