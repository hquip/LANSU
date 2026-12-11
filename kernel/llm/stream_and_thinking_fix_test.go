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

func TestAnthropicStreamEmptyInputJSONDeltaPreservesEmptyObject(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w,
			"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-test\"}}\n\n"+
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"tool_use\",\"id\":\"call-zero\",\"name\":\"list_tasks\",\"input\":{}}}\n\n"+
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"input_json_delta\",\"partial_json\":\"\"}}\n\n"+
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"tool_use\"}}\n\n"+
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
		)
	}))
	defer srv.Close()

	prov := NewAnthropicProvider(config.LLMConfig{BaseURL: srv.URL, Model: "claude-test", Stream: true})
	turn, err := prov.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "hi"}}, nil, nil)
	if err != nil {
		t.Fatalf("CompleteStream failed: %v", err)
	}
	if len(turn.ToolCalls) != 1 || turn.ToolCalls[0].Arguments != "{}" {
		t.Fatalf("expected preserved empty JSON object arguments, got %+v", turn.ToolCalls)
	}
}

func TestServiceStreamSurfacesUpstreamSSEErrorWithoutSpuriousMessageDelta(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w,
			"event: error\ndata: {\"type\":\"error\",\"error\":{\"message\":\"overloaded_error: capacity full\"}}\n\n",
		)
	}))
	defer srv.Close()

	svc, err := NewService(ServiceConfig{
		Format:     FormatAnthropic,
		BaseURL:    srv.URL,
		Model:      "claude-test",
		MaxRetries: -1,
	})
	if err != nil {
		t.Fatal(err)
	}
	var events []StreamEvent
	var gotErr error
	for ev, err := range svc.Stream(context.Background(), CompletionRequest{
		Messages: []ChatMessage{{Role: "user", Content: "hi"}},
	}) {
		if err != nil {
			gotErr = err
			break
		}
		events = append(events, ev)
	}
	if gotErr == nil || !strings.Contains(gotErr.Error(), "overloaded_error") {
		t.Fatalf("expected real SSE error, got %v", gotErr)
	}
	for _, ev := range events {
		if ev.Type == SEMessageDelta {
			t.Fatalf("unexpected SEMessageDelta emitted on zero-usage error: %+v", ev)
		}
	}
}

func TestGeminiWrapsNonObjectToolOutputsInStruct(t *testing.T) {
	msgs := []ChatMessage{
		{Role: "user", Content: "list"},
		{Role: "assistant", ToolCalls: []ToolCall{{ID: "c1", Name: "list_items", Arguments: `{}`}}},
		{Role: "tool", ToolCallID: "c1", Content: `["a","b"]`},
		{Role: "assistant", ToolCalls: []ToolCall{{ID: "c2", Name: "scalar_tool", Arguments: `{}`}}},
		{Role: "tool", ToolCallID: "c2", Content: `null`},
	}
	_, contents := geminiContents(msgs)
	raw, err := json.Marshal(contents)
	if err != nil {
		t.Fatal(err)
	}
	var parsed []struct {
		Role  string `json:"role"`
		Parts []struct {
			FunctionResponse *struct {
				Name     string         `json:"name"`
				Response map[string]any `json:"response"`
			} `json:"functionResponse,omitempty"`
		} `json:"parts"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		t.Fatalf("expected every functionResponse.response to be a JSON object, unmarshal failed: %v\nraw=%s", err, raw)
	}
	seen := 0
	for _, c := range parsed {
		for _, p := range c.Parts {
			if p.FunctionResponse != nil {
				seen++
				if p.FunctionResponse.Response == nil {
					t.Fatalf("nil response map for %s", p.FunctionResponse.Name)
				}
			}
		}
	}
	if seen != 2 {
		t.Fatalf("expected 2 functionResponses, got %d", seen)
	}
}

func TestThinkingDisabledAndAnthropicBudgetTokens(t *testing.T) {
	// DeepSeek thinking=disabled must disable thinking even if effort is supplied.
	ds := map[string]any{}
	applyReasoningEffort(ds, config.LLMConfig{Provider: "deepseek", ThinkingType: "disabled", ReasoningEffort: "low"}, "chat_completions")
	if _, hasEffort := ds["reasoning_effort"]; hasEffort {
		t.Fatalf("disabled thinking must not send reasoning_effort: %+v", ds)
	}
	if th, _ := ds["thinking"].(map[string]any); th["type"] != "disabled" {
		t.Fatalf("expected deepseek thinking.type=disabled, got %+v", ds)
	}

	// OpenAI default must not send reasoning_effort when thinking=disabled.
	oa := map[string]any{}
	applyReasoningEffort(oa, config.LLMConfig{Provider: "openai", ThinkingType: "disabled", ReasoningEffort: "low"}, "chat_completions")
	if _, hasEffort := oa["reasoning_effort"]; hasEffort {
		t.Fatalf("disabled thinking must not send openai reasoning_effort: %+v", oa)
	}

	// Anthropic thinking=enabled must include valid budget_tokens < max_tokens.
	ap := anthropicPayload(config.LLMConfig{Model: "claude-sonnet", MaxTokens: 16384, ThinkingType: "enabled", ReasoningEffort: "high"}, []ChatMessage{{Role: "user", Content: "hi"}}, nil)
	th, ok := ap["thinking"].(map[string]any)
	if !ok || th["type"] != "enabled" {
		t.Fatalf("expected anthropic thinking enabled, got %+v", ap["thinking"])
	}
	budget, _ := th["budget_tokens"].(int)
	if budget < 1024 || budget >= 16384 {
		t.Fatalf("expected valid budget_tokens, got %v", th["budget_tokens"])
	}

	// Anthropic thinking=disabled must omit output_config.
	apOff := anthropicPayload(config.LLMConfig{Model: "claude-sonnet", MaxTokens: 16384, ThinkingType: "disabled", ReasoningEffort: "low"}, []ChatMessage{{Role: "user", Content: "hi"}}, nil)
	if _, hasOut := apOff["output_config"]; hasOut {
		t.Fatalf("expected no output_config when thinking=disabled, got %+v", apOff["output_config"])
	}
}
