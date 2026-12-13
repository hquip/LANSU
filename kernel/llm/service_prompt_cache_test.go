package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestServiceAnthropicEnablesPromptCache(t *testing.T) {
	var capturedBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		capturedBody, _ = io.ReadAll(r.Body)
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"msg_1","type":"message","role":"assistant","content":[{"type":"text","text":"ok"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":2}}`))
	}))
	defer srv.Close()

	svc, err := NewService(ServiceConfig{
		Format:  FormatAnthropic,
		BaseURL: srv.URL,
		APIKey:  "test-key",
		Model:   "claude-sonnet-4-5",
	})
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	_, _, _, err = svc.Complete(context.Background(), CompletionRequest{
		System:   []string{"Static system instructions"},
		Messages: []ChatMessage{UserText("turn 1"), {Role: RoleAssistant, Content: "reply 1"}, UserText("turn 2")},
		Tools: []ToolSpec{{
			Name:        "read_file",
			Description: "Read a file",
			Parameters:  map[string]any{"type": "object"},
		}},
		MaxTokens: 128,
	})
	if err != nil {
		t.Fatalf("Complete: %v", err)
	}
	if !strings.Contains(string(capturedBody), `"cache_control"`) {
		t.Fatalf("expected Anthropic payload from llm.Service to include cache_control breakpoints, got: %s", string(capturedBody))
	}
	var payload map[string]any
	if err := json.Unmarshal(capturedBody, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	// Verify last message carries cache_control (multi-turn KV cache reuse).
	msgs, _ := payload["messages"].([]any)
	if len(msgs) == 0 {
		t.Fatalf("expected messages in payload")
	}
	lastMsg, _ := msgs[len(msgs)-1].(map[string]any)
	rawLast, _ := json.Marshal(lastMsg)
	if !strings.Contains(string(rawLast), `"cache_control"`) {
		t.Fatalf("expected last message to have cache_control breakpoint, got: %s", string(rawLast))
	}
}
