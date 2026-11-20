package harness

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xbai/config"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

func assertResolvedRejectedBatch(t *testing.T, messages []llm.ChatMessage, count int) {
	t.Helper()
	index := -1
	for i := len(messages) - 1; i >= 0; i-- {
		if messages[i].Role == "assistant" && len(messages[i].ToolCalls) > 0 {
			index = i
			break
		}
	}
	if index < 0 || len(messages[index].ToolCalls) != count || len(messages) != index+1+count {
		t.Fatalf("rejection did not resolve the whole assistant batch: %#v", messages)
	}
	seen := map[string]bool{}
	for i, call := range messages[index].ToolCalls {
		if !validToolIdentifier(call.ID) || seen[call.ID] || !validToolIdentifier(call.Name) || !validToolArguments(call.Arguments) {
			t.Fatalf("rejected batch has an invalid provider-facing placeholder: %#v", call)
		}
		seen[call.ID] = true
		result := messages[index+1+i]
		if result.Role != "tool" || result.ToolCallID != call.ID || !strings.HasPrefix(result.Content, "error:") || !strings.Contains(result.Content, "No tool in this batch was executed or sent for approval") {
			t.Fatalf("rejected call has missing or misleading result: %#v", result)
		}
	}
}

func TestRunnerRejectsEntireToolBatchBeforeHooksOrApproval(t *testing.T) {
	invalidUTF8 := "{\"text\":\"" + string([]byte{0xff}) + "\"}"
	cases := []struct {
		name   string
		change func(*llm.Turn)
	}{
		{"broken second JSON", func(turn *llm.Turn) { turn.ToolCalls[1].Arguments = `{"path":` }},
		{"missing arguments", func(turn *llm.Turn) { turn.ToolCalls[1].Arguments = "" }},
		{"array arguments", func(turn *llm.Turn) { turn.ToolCalls[1].Arguments = `[]` }},
		{"null arguments", func(turn *llm.Turn) { turn.ToolCalls[1].Arguments = `null` }},
		{"scalar arguments", func(turn *llm.Turn) { turn.ToolCalls[1].Arguments = `"text"` }},
		{"trailing JSON", func(turn *llm.Turn) { turn.ToolCalls[1].Arguments = `{} {}` }},
		{"invalid UTF8", func(turn *llm.Turn) { turn.ToolCalls[1].Arguments = invalidUTF8 }},
		{"missing second ID", func(turn *llm.Turn) { turn.ToolCalls[1].ID = "" }},
		{"duplicate ID", func(turn *llm.Turn) { turn.ToolCalls[1].ID = turn.ToolCalls[0].ID }},
		{"ID whitespace", func(turn *llm.Turn) { turn.ToolCalls[1].ID = " id " }},
		{"ID control", func(turn *llm.Turn) { turn.ToolCalls[1].ID = "id\x00" }},
		{"missing second name", func(turn *llm.Turn) { turn.ToolCalls[1].Name = "" }},
		{"name whitespace", func(turn *llm.Turn) { turn.ToolCalls[1].Name = " second " }},
		{"unknown second tool", func(turn *llm.Turn) { turn.ToolCalls[1].Name = "does_not_exist" }},
		{"OpenAI truncated batch", func(turn *llm.Turn) { turn.FinishReason = "length" }},
		{"Anthropic truncated batch", func(turn *llm.Turn) { turn.FinishReason = "max_tokens" }},
		{"Responses incomplete batch", func(turn *llm.Turn) { turn.FinishReason = "incomplete" }},
		{"Gemini truncated batch", func(turn *llm.Turn) { turn.FinishReason = "MAX_TOKENS" }},
		{"interrupted stream", func(turn *llm.Turn) {
			turn.Incomplete = true
			turn.IncompleteReason = "stream ended before terminal event"
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			first := &testTool{name: "first", effects: policy.Effects{policy.EffectWrite}}
			second := &testTool{name: "second", effects: policy.Effects{policy.EffectWrite}}
			registry := NewRegistry()
			registry.Register(first)
			registry.Register(second)
			turn := &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "first-id", Name: "first", Arguments: `{"path":"a.txt"}`}, {ID: "second-id", Name: "second", Arguments: `{}`}}}
			tc.change(turn)
			originalSecond := turn.ToolCalls[1]
			calls, approvals, beforeHooks, afterHooks, callEvents := 0, 0, 0, 0, 0
			var trace LLMTrace
			var checkpoint []llm.ChatMessage
			provider := llm.ProviderFunc(func(_ context.Context, messages []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
				calls++
				if calls == 1 {
					return turn, nil
				}
				assertResolvedRejectedBatch(t, messages, 2)
				if first.called || second.called || approvals != 0 || beforeHooks != 0 || afterHooks != 0 || callEvents != 0 {
					t.Fatalf("damaged batch started side effects: first=%v second=%v approvals=%d hooks=%d/%d events=%d", first.called, second.called, approvals, beforeHooks, afterHooks, callEvents)
				}
				return &llm.Turn{Content: "The requested batch was rejected."}, nil
			})
			runner := &Runner{
				Provider: provider, Tools: registry, LLMRetries: -1,
				Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
					approvals++
					return policy.Decision{Allowed: true}, nil
				}),
				Hooks: &Hooks{BeforeToolCall: func(context.Context, llm.ToolCall) (bool, string) { beforeHooks++; return false, "" }, AfterToolCall: func(context.Context, llm.ToolCall, string) { afterHooks++ }},
				Trace: func(value LLMTrace) {
					if value.StepNo == 1 {
						trace = value
					}
				},
				Checkpoint: func(messages []llm.ChatMessage) { checkpoint = messages },
				Emit: func(step Step) {
					if step.Kind == StepToolCall {
						callEvents++
					}
				},
				MaxToolResultChars: 1,
			}
			if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{}); err != nil {
				t.Fatal(err)
			}
			if calls != 2 || runner.Metrics().ToolCalls != 0 || trace.Error == "" || trace.ToolCalls[1] != originalSecond || turn.ToolCalls[1] != originalSecond {
				t.Fatalf("rejection changed raw calls or hid failure: calls=%d metrics=%#v trace=%#v raw=%#v", calls, runner.Metrics(), trace, turn)
			}
			if len(checkpoint) != 6 {
				t.Fatalf("unexpected resolved transcript length: %d", len(checkpoint))
			}
		})
	}
}

type batchRecordingTool struct {
	name string
	args []string
	err  error
}

func (tool *batchRecordingTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: tool.name, Parameters: map[string]any{"type": "object"}}
}
func (tool *batchRecordingTool) Active() bool            { return false }
func (tool *batchRecordingTool) Effects() policy.Effects { return policy.Effects{policy.EffectWrite} }
func (tool *batchRecordingTool) Call(_ context.Context, args string, _ models.Scope) (string, error) {
	tool.args = append(tool.args, args)
	return "saved", tool.err
}

func TestRunnerRepairsRejectedBatchWithoutExecutingOriginal(t *testing.T) {
	tool := &batchRecordingTool{name: "workspace_write_file"}
	registry := NewRegistry()
	registry.Register(tool)
	largeArgs := `{"path":"large.txt","content":"` + strings.Repeat("x", 128<<10) + `"}`
	calls, approvals := 0, 0
	provider := llm.ProviderFunc(func(_ context.Context, messages []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		switch calls {
		case 1:
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "a", Name: tool.name, Arguments: largeArgs}, {ID: "b", Name: tool.name, Arguments: "{"}}}, nil
		case 2:
			assertResolvedRejectedBatch(t, messages, 2)
			if len(tool.args) != 0 || approvals != 0 {
				t.Fatal("original batch ran")
			}
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "fixed", Name: tool.name, Arguments: largeArgs}}}, nil
		default:
			return &llm.Turn{Content: "saved complete content"}, nil
		}
	})
	runner := &Runner{Provider: provider, Tools: registry, MaxContextChars: 1 << 20, LLMRetries: -1, Approver: policy.ApproverFunc(func(_ context.Context, request policy.ApprovalRequest) (policy.Decision, error) {
		approvals++
		if request.Args != largeArgs {
			t.Fatal("large arguments changed before approval")
		}
		return policy.Decision{Allowed: true}, nil
	})}
	if _, err := runner.Run(context.Background(), "system", "write large content", models.Scope{}); err != nil {
		t.Fatal(err)
	}
	if calls != 3 || approvals != 1 || len(tool.args) != 1 || tool.args[0] != largeArgs {
		t.Fatalf("repair result calls=%d approvals=%d args=%d", calls, approvals, len(tool.args))
	}
}

func TestRunnerToolBatchRepairBudgetIsBounded(t *testing.T) {
	for _, budget := range []int{0, 1, -1} {
		t.Run(fmt.Sprint(budget), func(t *testing.T) {
			calls := 0
			var checkpoint []llm.ChatMessage
			runner := &Runner{MaxSteps: 20, MaxToolBatchRepairs: budget, LLMRetries: -1, Checkpoint: func(messages []llm.ChatMessage) { checkpoint = messages }, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
				calls++
				return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "bad", Name: "missing", Arguments: "{"}}}, nil
			})}
			want := 3
			if budget == 1 {
				want = 2
			}
			if budget < 0 {
				want = 1
			}
			final, err := runner.Run(context.Background(), "system", "goal", models.Scope{})
			if !errors.Is(err, ErrInvalidToolBatch) || calls != want || final != "" {
				t.Fatalf("calls=%d final=%q err=%v", calls, final, err)
			}
			assertResolvedRejectedBatch(t, checkpoint, 1)
		})
	}
}

func TestRunnerRejectsIncompleteFinalAndTrace(t *testing.T) {
	for _, reason := range []string{"length", "max_tokens", "MAX_TOKENS", "incomplete", "content_filter", "tool_calls", "tool_use"} {
		t.Run(reason, func(t *testing.T) {
			var trace LLMTrace
			finalEvents := 0
			runner := &Runner{LLMRetries: -1, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
				return &llm.Turn{Content: "partial final", FinishReason: reason}, nil
			}), Trace: func(value LLMTrace) { trace = value }, Emit: func(step Step) {
				if step.Kind == StepFinal {
					finalEvents++
				}
			}}
			final, err := runner.Run(context.Background(), "system", "goal", models.Scope{})
			if !errors.Is(err, ErrIncompleteModelOutput) || final != "" || finalEvents != 0 || trace.FinishReason != reason || !trace.Incomplete || trace.Error == "" {
				t.Fatalf("final=%q events=%d trace=%#v err=%v", final, finalEvents, trace, err)
			}
		})
	}
}

func TestRunnerStreamingTruncationRejectsCompleteLookingTools(t *testing.T) {
	for _, terminal := range []string{"length", "EOF"} {
		t.Run(terminal, func(t *testing.T) {
			tool := &testTool{name: "writer", effects: policy.Effects{policy.EffectWrite}}
			registry := NewRegistry()
			registry.Register(tool)
			requests := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
				requests++
				w.Header().Set("Content-Type", "text/event-stream")
				if requests == 1 {
					fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"partial\",\"tool_calls\":[{\"index\":0,\"id\":\"a\",\"function\":{\"name\":\"writer\",\"arguments\":\"{}\"}},{\"index\":1,\"id\":\"b\",\"function\":{\"name\":\"writer\",\"arguments\":\"{}\"}}]}}]}\n\n")
					if terminal != "EOF" {
						fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"length\"}]}\n\ndata: [DONE]\n\n")
					}
					return
				}
				var payload struct {
					Messages []struct {
						Role    string `json:"role"`
						Content string `json:"content"`
					} `json:"messages"`
				}
				if err := json.NewDecoder(request.Body).Decode(&payload); err != nil {
					t.Error(err)
				}
				results := 0
				for _, message := range payload.Messages {
					if message.Role == "tool" && strings.Contains(message.Content, "No tool in this batch was executed") {
						results++
					}
				}
				if results != 2 || tool.called {
					t.Errorf("incomplete streamed batch executed or was not fully resolved: results=%d called=%v", results, tool.called)
				}
				fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"content\":\"batch rejected\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n")
			}))
			defer server.Close()
			approvals := 0
			runner := &Runner{Provider: llm.NewOpenAICompatibleProvider(config.LLMConfig{BaseURL: server.URL, Model: "test", Stream: true}), Tools: registry, LLMRetries: -1, Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
				approvals++
				return policy.Decision{Allowed: true}, nil
			})}
			final, err := runner.Run(context.Background(), "system", "goal", models.Scope{})
			if err != nil || final != "batch rejected" || tool.called || approvals != 0 || requests != 2 {
				t.Fatalf("final=%q calls=%d approvals=%d executed=%v err=%v", final, requests, approvals, tool.called, err)
			}
		})
	}
}

func TestRunnerPreflightDoesNotRollBackRuntimeFailures(t *testing.T) {
	first := &batchRecordingTool{name: "first", err: errors.New("execution failed")}
	second := &batchRecordingTool{name: "second"}
	registry := NewRegistry()
	registry.Register(first)
	registry.Register(second)
	calls := 0
	runner := &Runner{Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		if calls == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "a", Name: "first", Arguments: `{}`}, {ID: "b", Name: "second", Arguments: `{}`}}}, nil
		}
		return &llm.Turn{Content: "first failed; second saved"}, nil
	}), Tools: registry, Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
		return policy.Decision{Allowed: true}, nil
	})}
	if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{}); err != nil {
		t.Fatal(err)
	}
	if len(first.args) != 1 || len(second.args) != 1 {
		t.Fatalf("runtime failure changed valid batch semantics: first=%d second=%d", len(first.args), len(second.args))
	}
}
