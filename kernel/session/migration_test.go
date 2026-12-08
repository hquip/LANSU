package session_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
	"xbai/session"
	"xbai/transcript"
)

func TestHistoricalResumeCreatesSeparateNativeRecordAndPreservesUsage(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "legacy.jsonl")
	raw := []byte("{\"type\":\"message\",\"session_id\":\"legacy\",\"message\":{\"role\":\"assistant\",\"content\":[{\"type\":\"tool_use\",\"id\":\"call\",\"name\":\"Read\",\"input\":{\"file_path\":\"secret-key.txt\",\"token\":\"exact-original\"}}]},\"usage\":{\"input_tokens\":10,\"output_tokens\":2,\"cache_read_tokens\":5}}\n")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	store := transcript.NewConversationStore(root)
	s := session.NewSession(session.Options{Transcript: store, DisableBackgroundTasks: true})
	defer s.Close()
	if err := s.Resume("legacy"); err != nil {
		t.Fatal(err)
	}
	if s.Usage().Total != 17 || !strings.Contains(s.Messages()[0].ToolCalls[0].Arguments, "exact-original") {
		t.Fatal("migration lost usage or private arguments")
	}
	next := session.NewSession(session.Options{Transcript: store, DisableBackgroundTasks: true})
	defer next.Close()
	if err := next.Resume("legacy"); err != nil {
		t.Fatal(err)
	}
	if len(next.Messages()) != 2 || next.Messages()[1].Role != llm.RoleTool || next.Messages()[1].ToolCallID != "call" {
		t.Fatal("interrupted call was not repaired exactly once")
	}
	if next.Usage().Total != 17 {
		t.Fatal("second resume lost migrated usage")
	}
	unchanged, _ := os.ReadFile(path)
	if string(unchanged) != string(raw) {
		t.Fatal("historical source overwritten")
	}
}

func TestFailedLegacyMigrationLeavesTranscriptUnchanged(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "legacy.jsonl")
	raw := []byte("{\"type\":\"message\",\"message\":{\"role\":\"user\",\"content\":\"small\"}}\n" +
		"{\"type\":\"message\",\"message\":{\"role\":\"assistant\",\"content\":\"" + strings.Repeat("x", 8<<20) + "\"}}\n")
	if err := os.WriteFile(path, raw, 0600); err != nil {
		t.Fatal(err)
	}
	store := transcript.NewConversationStore(root)
	s := session.NewSession(session.Options{Transcript: store, DisableBackgroundTasks: true})
	defer s.Close()
	if err := s.ResumeIfPresent("legacy"); err == nil || !strings.Contains(err.Error(), "transcript record too large") {
		t.Fatalf("expected failed migration, got %v", err)
	}
	if _, err := os.Stat(store.MainPath("legacy")); !os.IsNotExist(err) {
		t.Fatalf("migration published a partial transcript: %v", err)
	}
	if got, err := os.ReadFile(path); err != nil || string(got) != string(raw) {
		t.Fatalf("historical transcript changed: %v", err)
	}
}

func TestNativeStopReceivesCompletedTurnAndBudgetContinuationIsBounded(t *testing.T) {
	calls, stops := 0, 0
	p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		calls++
		return llm.FromParts(llm.RoleAssistant, []llm.Part{{Type: llm.BlockThinking, Thinking: "inspect"}, llm.TextBlock("done")}), "end_turn", llm.TokenUsage{Output: 10, Total: 10}, nil
	}}
	opts := session.Options{Provider: p, NonStreaming: true, PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true, TokenBudget: 1000, MaxTurns: 20, NativeHooks: &hook.Hooks{Stop: func(_ context.Context, request hook.StopRequest) hook.StopDecision {
		stops++
		last := request.Messages[len(request.Messages)-1]
		if last.Role != llm.RoleAssistant || last.Content != "done" {
			t.Error("stop did not see current assistant")
		}
		return hook.StopDecision{}
	}}}
	s := session.NewSession(opts)
	defer s.Close()
	for ev := range s.Prompt(context.Background(), "go") {
		if ev.Terminal != nil && ev.Terminal.Err != nil {
			t.Fatal(ev.Terminal.Err)
		}
	}
	if calls != 4 || stops != 1 {
		t.Fatalf("calls=%d terminal gates=%d", calls, stops)
	}
}
func TestMaxTokenEscalationDoesNotExecuteTruncatedCalls(t *testing.T) {
	calls := 0
	p := provider{call: func(req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		calls++
		if calls == 1 {
			return llm.ChatMessage{Role: llm.RoleAssistant, Content: "partial"}, "max_tokens", llm.TokenUsage{Output: 2}, nil
		}
		if req.MaxTokens != 64000 {
			t.Error("escalation cap lost")
		}
		return llm.ChatMessage{Role: llm.RoleAssistant, Content: "complete"}, "end_turn", llm.TokenUsage{Output: 3}, nil
	}}
	s := session.NewSession(session.Options{Provider: p, NonStreaming: true, DisableBackgroundTasks: true, MaxTokens: 128, MaxTurns: 3, EscalateMaxTokens: true})
	defer s.Close()
	for ev := range s.Prompt(context.Background(), "go") {
		if ev.Terminal != nil {
			if ev.Terminal.Err != nil || ev.Terminal.Text != "complete" || ev.Terminal.Usage.Output != 5 {
				raw, _ := json.Marshal(ev.Terminal)
				t.Fatalf("%s", raw)
			}
		}
	}
	if calls != 2 {
		t.Fatalf("calls=%d", calls)
	}
}

func TestNativeHTTPTruncationRecoversTextThroughSession(t *testing.T) {
	calls := 0
	endpoint := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			fmt.Fprint(w, `{"choices":[{"message":{"content":"part-"},"finish_reason":"length"}],"usage":{"prompt_tokens":1,"completion_tokens":2}}`)
		} else {
			fmt.Fprint(w, `{"choices":[{"message":{"content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":1,"completion_tokens":3}}`)
		}
	}))
	defer endpoint.Close()
	model, err := llm.NewService(llm.ServiceConfig{Format: llm.FormatOpenAI, BaseURL: endpoint.URL, Model: "fixture", MaxRetries: -1})
	if err != nil {
		t.Fatal(err)
	}
	s := session.NewSession(session.Options{Provider: model, NonStreaming: true, DisableBackgroundTasks: true, MaxTurns: 3})
	defer s.Close()
	finished := false
	for ev := range s.Prompt(context.Background(), "write report") {
		if ev.Terminal != nil {
			finished = ev.Terminal.Err == nil && ev.Terminal.Text == "part-done" && ev.Terminal.Usage.Output == 5
		}
	}
	if !finished || calls != 2 {
		t.Fatalf("finished=%v calls=%d", finished, calls)
	}
}
