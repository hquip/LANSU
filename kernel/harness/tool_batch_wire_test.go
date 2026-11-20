package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"xbai/config"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

func batchWireFixture(wire string, damaged bool) string {
	switch wire {
	case "chat_completions":
		if damaged {
			return `{"choices":[{"finish_reason":"tool_calls","message":{"tool_calls":[{"id":"good","function":{"name":"writer","arguments":"{}"}},{"id":"bad","function":{"name":"writer","arguments":"{"}}]}}]}`
		}
		return `{"choices":[{"finish_reason":"stop","message":{"content":"batch rejected"}}]}`
	case "responses":
		if damaged {
			return `{"status":"completed","output":[{"type":"function_call","id":"item1","call_id":"good","name":"writer","arguments":"{}"},{"type":"function_call","id":"item2","call_id":"bad","name":"writer","arguments":"{"}]}`
		}
		return `{"status":"completed","output_text":"batch rejected"}`
	case "anthropic_messages":
		if damaged {
			return `{"stop_reason":"tool_use","content":[{"type":"tool_use","id":"good","name":"writer","input":{}},{"type":"tool_use","id":"bad","name":"writer","input":null}]}`
		}
		return `{"stop_reason":"end_turn","content":[{"type":"text","text":"batch rejected"}]}`
	case "google_generative":
		if damaged {
			return `{"candidates":[{"finishReason":"STOP","content":{"parts":[{"functionCall":{"id":"good","name":"writer","args":{}}},{"functionCall":{"id":"bad","name":"writer","args":null}}]}}]}`
		}
		return `{"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"batch rejected"}]}}]}`
	default:
		panic("unsupported fixture wire")
	}
}

func writeBatchWireSSE(w http.ResponseWriter, wire, body string) {
	var parsed map[string]any
	_ = json.Unmarshal([]byte(body), &parsed)
	switch wire {
	case "chat_completions":
		choice := parsed["choices"].([]any)[0].(map[string]any)
		delta := choice["message"].(map[string]any)
		if calls, ok := delta["tool_calls"].([]any); ok {
			for index, call := range calls {
				call.(map[string]any)["index"] = index
			}
		}
		encoded, _ := json.Marshal(map[string]any{"choices": []any{map[string]any{"index": 0, "delta": delta, "finish_reason": choice["finish_reason"]}}})
		fmt.Fprintf(w, "data: %s\n\ndata: [DONE]\n\n", encoded)
	case "responses":
		fmt.Fprintf(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":%s}\n\n", body)
	case "anthropic_messages":
		fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{}}\n\n")
		for index, block := range parsed["content"].([]any) {
			encoded, _ := json.Marshal(map[string]any{"type": "content_block_start", "index": index, "content_block": block})
			fmt.Fprintf(w, "event: content_block_start\ndata: %s\n\n", encoded)
		}
		encoded, _ := json.Marshal(map[string]any{"type": "message_delta", "delta": map[string]any{"stop_reason": parsed["stop_reason"]}})
		fmt.Fprintf(w, "event: message_delta\ndata: %s\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n", encoded)
	case "google_generative":
		fmt.Fprintf(w, "data: %s\n\n", body)
	}
}

func countBatchWireResults(value any) int {
	count := 0
	switch value := value.(type) {
	case map[string]any:
		if value["role"] == "tool" || value["type"] == "function_call_output" || value["type"] == "tool_result" || value["functionResponse"] != nil {
			count++
		}
		for _, child := range value {
			count += countBatchWireResults(child)
		}
	case []any:
		for _, child := range value {
			count += countBatchWireResults(child)
		}
	}
	return count
}

func TestRunnerAllWireFormatsRejectDamagedSecondCallBeforeExecution(t *testing.T) {
	for _, wire := range []string{"chat_completions", "responses", "anthropic_messages", "google_generative"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%v", wire, stream), func(t *testing.T) {
				tool := &testTool{name: "writer", effects: policy.Effects{policy.EffectWrite}}
				registry := NewRegistry()
				registry.Register(tool)
				requests, approvals, hooks := 0, 0, 0
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
					requests++
					if requests > 1 {
						var payload map[string]any
						if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
							t.Error(err)
						}
						if count := countBatchWireResults(payload); count != 2 || tool.called || approvals != 0 || hooks != 0 {
							t.Errorf("bad wire batch executed or lost error results: count=%d called=%v approvals=%d hooks=%d", count, tool.called, approvals, hooks)
						}
					}
					body := batchWireFixture(wire, requests == 1)
					if stream {
						w.Header().Set("Content-Type", "text/event-stream")
						writeBatchWireSSE(w, wire, body)
					} else {
						w.Header().Set("Content-Type", "application/json")
						fmt.Fprint(w, body)
					}
				}))
				defer server.Close()
				cfg := config.LLMConfig{BaseURL: server.URL, Model: "fixture", WireAPI: wire, Stream: stream}
				var provider llm.Provider
				switch wire {
				case "anthropic_messages":
					provider = llm.NewAnthropicProvider(cfg)
				case "google_generative":
					provider = llm.NewGeminiProvider(cfg)
				default:
					provider = llm.NewOpenAICompatibleProvider(cfg)
				}
				runner := &Runner{Provider: provider, Tools: registry, LLMRetries: -1, Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
					approvals++
					return policy.Decision{Allowed: true}, nil
				}), Hooks: &Hooks{BeforeToolCall: func(context.Context, llm.ToolCall) (bool, string) { hooks++; return false, "" }}}
				final, err := runner.Run(context.Background(), "system", "goal", models.Scope{})
				if err != nil || final != "batch rejected" || requests != 2 || tool.called || approvals != 0 || hooks != 0 {
					t.Fatalf("final=%q requests=%d called=%v approvals=%d hooks=%d err=%v", final, requests, tool.called, approvals, hooks, err)
				}
			})
		}
	}
}
