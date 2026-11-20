package harness

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

func TestThinkingOnlyLengthStopContinuesWithoutReplayingCompletedTool(t *testing.T) {
	effects := 0
	probe := &runtimeProbe{name: "mutate", write: true, run: func(context.Context) (string, error) {
		effects++
		return "effect-once", nil
	}}
	reg := NewRegistry()
	reg.Register(probe)
	calls, progress := 0, 0
	r := &Runner{Tools: reg, MaxSteps: 6, OutputRecoveryTurns: 2, Approver: permission.ApproverFunc(func(context.Context, permission.ApprovalRequest) (permission.Decision, error) {
		return permission.Decision{Allowed: true}, nil
	}), Emit: func(step Step) {
		if step.Kind == StepRecovery {
			progress++
		}
	}, Provider: llm.ProviderFunc(func(_ context.Context, messages []llm.ChatMessage, specs []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		switch calls {
		case 1:
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "once", Name: "mutate", Arguments: `{}`}}, FinishReason: "tool_calls"}, nil
		case 2:
			return &llm.Turn{FinishReason: "max_tokens"}, nil
		default:
			found := 0
			for _, message := range messages {
				if message.Role == "tool" && message.ToolCallID == "once" {
					found++
				}
				if message.Role == "assistant" && message.Content == "" && len(message.ToolCalls) == 0 {
					t.Error("empty interrupted assistant was added to the provider history")
				}
			}
			if found != 1 || len(specs) == 0 || !strings.Contains(messages[len(messages)-1].Content, "Do not restart") {
				t.Error("valid tool progress or recovery instruction was lost")
			}
			return &llm.Turn{Content: "final answer", FinishReason: "stop"}, nil
		}
	})}
	final, err := r.Run(context.Background(), "system", "complete the task", scope.Scope{})
	if err != nil || final != "final answer" || calls != 3 || progress != 1 || effects != 1 {
		t.Fatalf("final=%q calls=%d progress=%d effects=%d err=%v", final, calls, progress, effects, err)
	}
}

func TestToolBatchRepairAllowanceResetsAfterProgress(t *testing.T) {
	for _, reset := range []bool{false, true} {
		t.Run(fmt.Sprint("reset=", reset), func(t *testing.T) {
			calls, effects := 0, 0
			reg := NewRegistry()
			reg.Register(&runtimeProbe{name: "mutate", write: true, run: func(context.Context) (string, error) {
				effects++
				return "effect completed", nil
			}})
			r := &Runner{Tools: reg, MaxSteps: 9, MaxToolBatchRepairs: 1, ResetToolBatchRepairsOnProgress: reset,
				Approver: permission.ApproverFunc(func(context.Context, permission.ApprovalRequest) (permission.Decision, error) {
					return permission.Decision{Allowed: true}, nil
				}), Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
					calls++
					if calls == 7 {
						return &llm.Turn{Content: "all three sections saved", FinishReason: "stop"}, nil
					}
					finish := "tool_calls"
					if calls%2 == 1 {
						finish = "max_tokens"
					}
					return &llm.Turn{FinishReason: finish, ToolCalls: []llm.ToolCall{{ID: fmt.Sprint("call-", calls), Name: "mutate", Arguments: fmt.Sprintf(`{"section":%d}`, calls)}}}, nil
				})}
			final, err := r.Run(context.Background(), "system", "save sections", scope.Scope{})
			if reset {
				if err != nil || calls != 7 || effects != 3 || final != "all three sections saved" {
					t.Fatalf("calls=%d effects=%d final=%q err=%v", calls, effects, final, err)
				}
			} else if !errors.Is(err, ErrInvalidToolBatch) || calls != 3 || effects != 1 {
				t.Fatalf("per-run repair bound changed: calls=%d effects=%d err=%v", calls, effects, err)
			}
		})
	}
}

func TestThinkingOnlyRecoveryIsBoundedAndDoesNotRetryStreamEOF(t *testing.T) {
	for _, tc := range []struct {
		name, finish, incomplete string
		want                     int
	}{
		{name: "length", finish: "max_tokens", want: 3},
		{name: "stream_eof", incomplete: "stream_eof", want: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			calls := 0
			r := &Runner{OutputRecoveryTurns: 2, MaxSteps: 8, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
				calls++
				return &llm.Turn{FinishReason: tc.finish, Incomplete: true, IncompleteReason: tc.incomplete}, nil
			})}
			final, err := r.Run(context.Background(), "system", "answer", scope.Scope{})
			if !errors.Is(err, ErrIncompleteModelOutput) || final != "" || calls != tc.want {
				t.Fatalf("calls=%d final=%q err=%v", calls, final, err)
			}
		})
	}
}
