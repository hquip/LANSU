package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xbai/config"
)

func TestAnthropicStreamingTextAndToolInput(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload["stream"] != true {
			t.Fatalf("stream payload=%#v", payload["stream"])
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-stream\",\"usage\":{\"input_tokens\":3}}}\n\n")
		fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n")
		fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"checking\"}}\n\n")
		fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"tool_use\",\"id\":\"toolu-1\",\"name\":\"read_file\",\"input\":{}}}\n\n")
		fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"{\\\"path\\\":\"}}\n\n")
		fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\\\"a.txt\\\"}\"}}\n\n")
		fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":4}}\n\n")
		fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	}))
	defer server.Close()
	p := NewAnthropicProvider(config.LLMConfig{Stream: true, BaseURL: server.URL, Model: "claude-stream"})
	var delta string
	turn, err := p.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "go"}}, nil, func(d StreamDelta) { delta += d.Content })
	if err != nil {
		t.Fatal(err)
	}
	if turn.Content != "checking" || delta != "checking" || turn.Model != "claude-stream" {
		t.Fatalf("turn=%#v delta=%q", turn, delta)
	}
	if len(turn.ToolCalls) != 1 || turn.ToolCalls[0].Arguments != `{"path":"a.txt"}` {
		t.Fatalf("tool calls=%#v", turn.ToolCalls)
	}
	if turn.Usage["input_tokens"] == nil || turn.Usage["output_tokens"] == nil {
		t.Fatalf("usage=%#v", turn.Usage)
	}
}

func TestAnthropicProviderToolCallAndWireShape(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-api-key") != "secret" || r.Header.Get("anthropic-version") == "" {
			t.Errorf("missing Anthropic auth headers")
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload["system"] != "system" {
			t.Errorf("system = %#v", payload["system"])
		}
		messages, ok := payload["messages"].([]any)
		if !ok || len(messages) != 3 {
			t.Fatalf("messages = %#v", payload["messages"])
		}
		tools, ok := payload["tools"].([]any)
		if !ok || len(tools) != 1 {
			t.Fatalf("tools = %#v", payload["tools"])
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"claude-test","content":[{"type":"text","text":"checking"},{"type":"tool_use","id":"toolu_1","name":"read_file","input":{"path":"a.txt"}}]}`))
	}))
	defer server.Close()

	provider := NewAnthropicProvider(config.LLMConfig{BaseURL: server.URL, APIKey: "secret", Model: "claude-test", MaxTokens: 100})
	turn, err := provider.Complete(context.Background(), []ChatMessage{
		{Role: "system", Content: "system"},
		{Role: "user", Content: "inspect"},
		{Role: "assistant", Content: "", ToolCalls: []ToolCall{{ID: "old", Name: "x", Arguments: `{"a":1}`}}},
		{Role: "tool", ToolCallID: "old", Content: "ok"},
	}, []ToolSpec{{Name: "read_file", Parameters: map[string]any{"type": "object"}}})
	if err != nil {
		t.Fatal(err)
	}
	if turn.Content != "checking" || len(turn.ToolCalls) != 1 || turn.ToolCalls[0].ID != "toolu_1" {
		t.Fatalf("turn = %#v", turn)
	}
}

func TestAnthropicProviderUsesBearerAuthTokenWhenConfigured(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer oauth-token" || r.Header.Get("x-api-key") != "" {
			t.Fatalf("unexpected Anthropic bearer headers: Authorization=%q x-api-key=%q", r.Header.Get("Authorization"), r.Header.Get("x-api-key"))
		}
		_, _ = w.Write([]byte(`{"model":"claude","content":[{"type":"text","text":"ok"}]}`))
	}))
	defer server.Close()
	provider := NewAnthropicProvider(config.LLMConfig{BaseURL: server.URL, AuthToken: "oauth-token", Model: "claude"})
	turn, err := provider.Complete(context.Background(), []ChatMessage{{Role: "user", Content: "ping"}}, nil)
	if err != nil || turn.Content != "ok" {
		t.Fatalf("turn=%#v err=%v", turn, err)
	}
}

func TestNewProviderSelectsNativeClaude(t *testing.T) {
	if _, ok := NewProvider(config.LLMConfig{Provider: "claude"}).(*AnthropicProvider); !ok {
		t.Fatal("claude provider did not select AnthropicProvider")
	}
}

func TestAnthropicMessagesMergeConsecutiveToolResults(t *testing.T) {
	_, messages := anthropicMessages([]ChatMessage{
		{Role: "user", Content: "go"},
		{Role: "assistant", ToolCalls: []ToolCall{{ID: "a", Name: "one", Arguments: `{}`}, {ID: "b", Name: "two", Arguments: `{}`}}},
		{Role: "tool", ToolCallID: "a", Content: "1"},
		{Role: "tool", ToolCallID: "b", Content: "2"},
	})
	if len(messages) != 3 {
		t.Fatalf("messages = %#v", messages)
	}
	last, _ := messages[2]["content"].([]any)
	if len(last) != 2 || !strings.Contains(last[0].(map[string]any)["tool_use_id"].(string), "a") {
		t.Fatalf("merged tool results = %#v", last)
	}
}
