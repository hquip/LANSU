package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

	// Anthropic thinking=off alias must normalize to type=disabled and omit output_config.
	apAlias := anthropicPayload(config.LLMConfig{Model: "claude-sonnet", MaxTokens: 16384, ThinkingType: "off", ReasoningEffort: "high"}, []ChatMessage{{Role: "user", Content: "hi"}}, nil)
	if thOff, _ := apAlias["thinking"].(map[string]any); thOff["type"] != "disabled" {
		t.Fatalf("expected anthropic thinking=off normalized to disabled, got %+v", apAlias["thinking"])
	}
	if _, hasOut := apAlias["output_config"]; hasOut {
		t.Fatalf("expected no output_config when thinking=off, got %+v", apAlias["output_config"])
	}
}

func TestThinkingOffPropagatesAcrossOpenAICompatAndGemini(t *testing.T) {
	cases := []struct {
		name  string
		cfg   config.LLMConfig
		check func(t *testing.T, p map[string]any)
	}{
		{
			name: "openai-compat deepseek",
			cfg:  config.LLMConfig{Provider: "openai", Model: "deepseek-reasoner", ThinkingType: "disabled", ReasoningEffort: "high"},
			check: func(t *testing.T, p map[string]any) {
				if th, _ := p["thinking"].(map[string]any); th["type"] != "disabled" {
					t.Fatalf("expected deepseek thinking.type=disabled, got %+v", p)
				}
			},
		},
		{
			name: "openai-compat qwen",
			cfg:  config.LLMConfig{Provider: "openai", Model: "qwen3-235b-a22b", ThinkingType: "disabled"},
			check: func(t *testing.T, p map[string]any) {
				if v, ok := p["enable_thinking"].(bool); !ok || v {
					t.Fatalf("expected qwen enable_thinking=false, got %+v", p)
				}
			},
		},
		{
			name: "openai-compat glm",
			cfg:  config.LLMConfig{Provider: "openai", Model: "glm-4.5", ThinkingType: "disabled"},
			check: func(t *testing.T, p map[string]any) {
				if th, _ := p["thinking"].(map[string]any); th["type"] != "disabled" {
					t.Fatalf("expected glm thinking.type=disabled, got %+v", p)
				}
			},
		},
		{
			name: "openai-compat kimi",
			cfg:  config.LLMConfig{Provider: "openai", Model: "kimi-k2-thinking", ThinkingType: "disabled"},
			check: func(t *testing.T, p map[string]any) {
				if th, _ := p["thinking"].(map[string]any); th["type"] != "disabled" {
					t.Fatalf("expected kimi thinking.type=disabled, got %+v", p)
				}
			},
		},
		{
			name: "openai-compat openrouter",
			cfg:  config.LLMConfig{Provider: "openai", BaseURL: "https://openrouter.ai/api/v1", Model: "anthropic/claude-sonnet-4", ThinkingType: "disabled"},
			check: func(t *testing.T, p map[string]any) {
				if r, _ := p["reasoning"].(map[string]any); r["enabled"] != false {
					t.Fatalf("expected openrouter reasoning.enabled=false, got %+v", p)
				}
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p := map[string]any{}
			applyReasoningEffort(p, tc.cfg, "chat_completions")
			if _, hasEffort := p["reasoning_effort"]; hasEffort {
				t.Fatalf("disabled thinking must never send reasoning_effort: %+v", p)
			}
			tc.check(t, p)
		})
	}

	gp := geminiPayload(config.LLMConfig{Model: "gemini-2.5-pro", ThinkingType: "disabled"}, []ChatMessage{{Role: "user", Content: "hi"}}, nil)
	gc, _ := gp["generationConfig"].(map[string]any)
	tc, _ := gc["thinkingConfig"].(map[string]any)
	if tc["thinkingBudget"] != 0 {
		t.Fatalf("expected gemini thinkingConfig.thinkingBudget=0, got %+v", gp["generationConfig"])
	}
}

func TestServiceStreamEmitsThinkingDeltasLiveWithoutPostTurnDuplication(t *testing.T) {
	releaseSecond := make(chan struct{})
	var serverFinished atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, ok := w.(http.Flusher)
		if !ok {
			http.Error(w, "no flusher", 500)
			return
		}
		fmt.Fprint(w,
			"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-test\"}}\n\n"+
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"thinking\",\"thinking\":\"\"}}\n\n"+
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"step 1. \"}}\n\n",
		)
		flusher.Flush()
		select {
		case <-releaseSecond:
		case <-r.Context().Done():
			return
		case <-time.After(5 * time.Second):
			return
		}
		fmt.Fprint(w,
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"thinking_delta\",\"thinking\":\"step 2.\"}}\n\n"+
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"signature_delta\",\"signature\":\"sig-live\"}}\n\n"+
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"+
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":1,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"+
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":1,\"delta\":{\"type\":\"text_delta\",\"text\":\"final answer\"}}\n\n"+
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":1}\n\n"+
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n"+
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
		)
		flusher.Flush()
		serverFinished.Store(true)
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

	acc := NewAccumulator()
	var thinkingChunks []string
	var textChunks []string
	var sig string
	released := false
	for ev, err := range svc.Stream(context.Background(), CompletionRequest{
		Messages: []ChatMessage{{Role: "user", Content: "hi"}},
	}) {
		if err != nil {
			t.Fatalf("Stream failed: %v", err)
		}
		acc.Add(ev)
		switch ev.Type {
		case SEThinkingDelta:
			if !released {
				if serverFinished.Load() {
					t.Fatal("first SEThinkingDelta arrived only after stream completed (not live)")
				}
				released = true
				close(releaseSecond)
			}
			thinkingChunks = append(thinkingChunks, ev.Text)
		case SEThinkingSignature:
			sig = ev.Text
		case SETextDelta:
			textChunks = append(textChunks, ev.Text)
		}
	}
	if !released {
		close(releaseSecond)
		t.Fatal("expected live SEThinkingDelta before stream end")
	}
	if got := strings.Join(thinkingChunks, ""); got != "step 1. step 2." {
		t.Fatalf("expected non-duplicated live thinking %q, got %q (chunks=%q)", "step 1. step 2.", got, thinkingChunks)
	}
	if sig != "sig-live" {
		t.Fatalf("expected thinking signature sig-live, got %q", sig)
	}
	if got := strings.Join(textChunks, ""); got != "final answer" {
		t.Fatalf("expected text %q, got %q", "final answer", got)
	}
	if len(acc.parts) != 2 || acc.parts[0].Type != BlockThinking || acc.parts[0].Thinking != "step 1. step 2." || acc.parts[0].Signature != "sig-live" || acc.parts[1].Type != BlockText || acc.parts[1].Text != "final answer" {
		t.Fatalf("unexpected coalesced accumulator parts: %+v", acc.parts)
	}
}

func TestServiceEmptyResponseRetryAppliesToAnthropicAndSkipsPolicyStop(t *testing.T) {
	t.Run("retries empty normal stop on Anthropic", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			if calls.Add(1) == 1 {
				fmt.Fprint(w, `{"id":"m1","type":"message","role":"assistant","model":"claude-test","content":[],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":0}}`)
				return
			}
			fmt.Fprint(w, `{"id":"m2","type":"message","role":"assistant","model":"claude-test","content":[{"type":"text","text":"recovered"}],"stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":5}}`)
		}))
		defer srv.Close()

		svc, err := NewService(ServiceConfig{
			Format:                FormatAnthropic,
			BaseURL:               srv.URL,
			Model:                 "claude-test",
			MaxRetries:            -1,
			EmptyResponseRetries:  1,
			EmptyResponseInterval: time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		msg, _, _, err := svc.Complete(context.Background(), CompletionRequest{
			Messages: []ChatMessage{{Role: "user", Content: "hi"}},
		})
		if err != nil {
			t.Fatalf("Complete failed: %v", err)
		}
		if calls.Load() != 2 {
			t.Fatalf("expected 2 calls after 1 empty-response retry, got %d", calls.Load())
		}
		if msg.Content != "recovered" {
			t.Fatalf("expected recovered text, got %q", msg.Content)
		}
	})

	t.Run("never retries upstream policy refusal", func(t *testing.T) {
		var calls atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			calls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			fmt.Fprint(w, `{"id":"m1","type":"message","role":"assistant","model":"claude-test","content":[],"stop_reason":"refusal","usage":{"input_tokens":10,"output_tokens":0}}`)
		}))
		defer srv.Close()

		svc, err := NewService(ServiceConfig{
			Format:                FormatAnthropic,
			BaseURL:               srv.URL,
			Model:                 "claude-test",
			MaxRetries:            -1,
			EmptyResponseRetries:  2,
			EmptyResponseInterval: time.Millisecond,
		})
		if err != nil {
			t.Fatal(err)
		}
		_, stop, _, err := svc.Complete(context.Background(), CompletionRequest{
			Messages: []ChatMessage{{Role: "user", Content: "hi"}},
		})
		if err != nil {
			t.Fatalf("unexpected transport error: %v", err)
		}
		if stop != "refusal" {
			t.Fatalf("expected stop_reason refusal, got %q", stop)
		}
		if calls.Load() != 1 {
			t.Fatalf("policy refusal must never be retried, got %d calls", calls.Load())
		}
	})
}

func TestPartsRecognizesResponsesReasoningContentAndEncryptedThoughts(t *testing.T) {
	responsesMsg := ChatMessage{
		Role: RoleAssistant,
		Protocol: &ProtocolState{
			Format: "openai-responses",
			Items: []json.RawMessage{
				json.RawMessage(`{"type":"reasoning","content":[{"type":"reasoning_text","text":"deep trace"}]}`),
				json.RawMessage(`{"type":"reasoning","encrypted_content":"enc-blob"}`),
			},
		},
	}
	parts := Parts(responsesMsg)
	if len(parts) != 2 || parts[0].Type != BlockThinking || parts[0].Thinking != "deep trace" || parts[1].Type != BlockThinking || parts[1].Signature != "enc-blob" {
		t.Fatalf("expected 2 reasoning parts from Responses items, got %+v", parts)
	}

	geminiEncrypted := ChatMessage{
		Role: RoleAssistant,
		Protocol: &ProtocolState{
			Format: "gemini",
			Items:  []json.RawMessage{json.RawMessage(`{"thought":true,"thoughtSignature":"gem-sig"}`)},
		},
	}
	gparts := Parts(geminiEncrypted)
	if len(gparts) != 1 || gparts[0].Type != BlockThinking || gparts[0].Signature != "gem-sig" {
		t.Fatalf("expected encrypted Gemini thought part, got %+v", gparts)
	}
}

func TestServiceTurnDoesNotRetryEmptyAfterStreamingThinkingDelta(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		// Simulate an OpenAI Responses stream that emits live reasoning deltas
		// and finishes with completed status + empty output list.
		fmt.Fprint(w,
			"event: response.reasoning_text.delta\ndata: {\"type\":\"response.reasoning_text.delta\",\"delta\":\"thinking live\"}\n\n"+
				"event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"id\":\"r1\",\"status\":\"completed\",\"output\":[]}}\n\n",
		)
	}))
	defer srv.Close()

	svc, err := NewService(ServiceConfig{
		Format:                FormatOpenAIResponses,
		BaseURL:               srv.URL,
		Model:                 "o4-mini",
		MaxRetries:            -1,
		EmptyResponseRetries:  2,
		EmptyResponseInterval: time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}
	var thinking strings.Builder
	for ev, err := range svc.Stream(context.Background(), CompletionRequest{
		Messages: []ChatMessage{{Role: "user", Content: "hi"}},
	}) {
		if err != nil {
			t.Fatalf("Stream failed: %v", err)
		}
		if ev.Type == SEThinkingDelta {
			thinking.WriteString(ev.Text)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("Service.turn must not retry after live thinking delta was already emitted, got %d calls", calls.Load())
	}
	if thinking.String() != "thinking live" {
		t.Fatalf("expected single non-duplicated thinking delta, got %q", thinking.String())
	}
}
