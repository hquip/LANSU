package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestServiceChatGenerationSettingsAndCacheUsage(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprint(stream), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req map[string]any
				json.NewDecoder(r.Body).Decode(&req)
				if _, ok := req["temperature"]; ok {
					t.Error("unset temperature sent")
				}
				if req["max_completion_tokens"] != float64(123) {
					t.Error("wrong token field")
				}
				if _, ok := req["max_tokens"]; ok {
					t.Error("duplicate token cap")
				}
				if _, ok := req["stop"]; !ok {
					t.Error("stop sequences lost")
				}
				if stream {
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"done\"},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":10,\"prompt_tokens_details\":{\"cached_tokens\":6},\"completion_tokens\":2}}\n\ndata: [DONE]\n\n")
				} else {
					fmt.Fprint(w, `{"choices":[{"message":{"content":"done"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"prompt_tokens_details":{"cached_tokens":6},"completion_tokens":2}}`)
				}
			}))
			defer server.Close()
			p, _ := NewService(ServiceConfig{Format: FormatOpenAI, BaseURL: server.URL, Model: "fixture", MaxTokensField: MaxTokensFieldCompletion, MaxRetries: -1})
			req := CompletionRequest{Messages: []ChatMessage{UserText("hello")}, MaxTokens: 123, Stop: []string{"halt"}}
			var u TokenUsage
			var text string
			if stream {
				a := NewAccumulator()
				for e, err := range p.Stream(context.Background(), req) {
					if err != nil {
						t.Fatal(err)
					}
					a.Add(e)
				}
				u = a.Usage
				text = a.Message().Content
			} else {
				m, _, usage, err := p.Complete(context.Background(), req)
				if err != nil {
					t.Fatal(err)
				}
				text = m.Content
				u = usage
			}
			if text != "done" || u.Input != 4 || u.CacheRead != 6 || u.Output != 2 || u.Total != 12 {
				t.Fatalf("text=%q usage=%+v", text, u)
			}
		})
	}
}
func TestServiceInterruptedStreamKeepsUsageWithoutRetry(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":7,\"cache_read_input_tokens\":3}}}\n\ndata: broken\n\n")
	}))
	defer server.Close()
	p, _ := NewService(ServiceConfig{Format: FormatAnthropic, BaseURL: server.URL, Model: "fixture", MaxRetries: 2})
	a := NewAccumulator()
	failed := false
	for e, err := range p.Stream(context.Background(), CompletionRequest{Messages: []ChatMessage{UserText("hello")}}) {
		a.Add(e)
		if err != nil {
			failed = true
		}
	}
	if !failed || calls != 1 || a.Usage.Input != 7 || a.Usage.CacheRead != 3 {
		t.Fatalf("failed=%v calls=%d usage=%+v", failed, calls, a.Usage)
	}
}
func TestLegacySignedReplayAndThinkingDisable(t *testing.T) {
	for _, disabled := range []bool{false, true} {
		t.Run(fmt.Sprint(disabled), func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req map[string]any
				json.NewDecoder(r.Body).Decode(&req)
				raw, _ := json.Marshal(req)
				if strings.Contains(string(raw), "signed-proof") == disabled {
					t.Error("signed replay policy violated")
				}
				blocks, ok := req["system"].([]any)
				if !ok || len(blocks) != 2 {
					t.Error("system segments lost")
				} else if _, ok := blocks[0].(map[string]any)["cache_control"]; !ok {
					t.Error("dynamic cache boundary lost")
				}
				fmt.Fprint(w, `{"stop_reason":"end_turn","content":[{"type":"text","text":"done"}]}`)
			}))
			defer server.Close()
			var old ChatMessage
			json.Unmarshal([]byte(`{"role":"assistant","content":[{"type":"thinking","thinking":"private","signature":"signed-proof"},{"type":"text","text":"answer"}]}`), &old)
			p, _ := NewService(ServiceConfig{Format: FormatAnthropic, BaseURL: server.URL, Model: "fixture", MaxRetries: -1})
			req := CompletionRequest{System: []string{"stable", "dynamic"}, DynamicBoundary: 1, Messages: []ChatMessage{UserText("hello"), old, UserText("continue")}}
			if disabled {
				req.Thinking = "disabled"
			}
			_, _, _, err := p.Complete(context.Background(), req)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}
func TestResponsesUsageSubtractsCacheAndGeminiBillsThoughts(t *testing.T) {
	r := NormalizeUsage(map[string]any{"input_tokens": 100, "input_tokens_details": map[string]any{"cached_tokens": 70}, "output_tokens": 4})
	if r.Input != 30 || r.CacheRead != 70 || r.Total != 104 {
		t.Fatalf("responses %+v", r)
	}
	g := NormalizeUsage(map[string]any{"promptTokenCount": 5, "candidatesTokenCount": 2, "thoughtsTokenCount": 3})
	if g.Output != 5 || g.Total != 10 {
		t.Fatalf("gemini %+v", g)
	}
}

func TestEmptyResponseRetriesPreserveBilledUsage(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		fmt.Fprint(w, `{"choices":[{"message":{"content":""},"finish_reason":"stop"}],"usage":{"prompt_tokens":4,"completion_tokens":1}}`)
	}))
	defer server.Close()
	p, _ := NewService(ServiceConfig{Format: FormatOpenAI, BaseURL: server.URL, Model: "fixture", MaxRetries: -1, EmptyResponseRetries: 2, EmptyResponseInterval: time.Millisecond})
	_, _, usage, err := p.Complete(context.Background(), CompletionRequest{Messages: []ChatMessage{UserText("hello")}})
	if err != nil || calls != 3 || usage.Input != 12 || usage.Output != 3 || usage.Total != 15 {
		t.Fatalf("calls=%d usage=%+v err=%v", calls, usage, err)
	}
}

func TestHistoricalSnapshotToolSchemasReadIntoNativeModel(t *testing.T) {
	var request CompletionRequest
	err := json.Unmarshal([]byte(`{"System":["policy"],"Messages":[{"role":"user","content":[{"type":"text","text":"question"}]}],"Tools":[{"name":"read","input_schema":{"type":"object","required":["path"]}}]}`), &request)
	if err != nil || len(request.Tools) != 1 || request.Tools[0].Name != "read" || request.Tools[0].Parameters["type"] != "object" || request.Messages[0].Content != "question" {
		t.Fatalf("legacy snapshot unreadable: %v", err)
	}
}
