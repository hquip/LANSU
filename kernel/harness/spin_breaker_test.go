package harness

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

type spinTestTool struct {
	name string
	fn   func(args string) (string, error)
}

func (t spinTestTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        t.name,
		Description: "test tool",
		Parameters:  map[string]any{"type": "object"},
	}
}
func (t spinTestTool) Active() bool                               { return false }
func (t spinTestTool) Effects() permission.Effects                { return permission.Effects{permission.EffectRead} }
func (t spinTestTool) Call(_ context.Context, args string, _ scope.Scope) (string, error) {
	return t.fn(args)
}

func TestRunnerSpinBreakerConsecutiveBlockedTurns(t *testing.T) {
	reg := NewRegistry()
	reg.Register(spinTestTool{name: "probe", fn: func(string) (string, error) { return "ok", nil }})

	calls := 0
	r := &Runner{
		Tools:                      reg,
		MaxSteps:                   20,
		MaxConsecutiveBlockedTurns: DefaultMaxConsecutiveBlocked,
		Hooks: &hook.Hooks{
			BeforeToolCall: func(context.Context, llm.ToolCall) (bool, string) {
				return true, "quota reached"
			},
		},
		Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
			calls++
			return &llm.Turn{
				ToolCalls: []llm.ToolCall{{
					ID:        fmt.Sprintf("c%d", calls),
					Name:      "probe",
					Arguments: fmt.Sprintf(`{"n":%d}`, calls),
				}},
			}, nil
		}),
	}
	_, err := r.Run(context.Background(), "system", "goal", scope.Scope{})
	if !errors.Is(err, ErrSpinLoop) {
		t.Fatalf("expected ErrSpinLoop after consecutive blocked turns, got %v", err)
	}
	if calls != DefaultMaxConsecutiveBlocked {
		t.Fatalf("expected %d model calls before spin break, got %d", DefaultMaxConsecutiveBlocked, calls)
	}
}

func TestRunnerSpinBreakerConsecutiveFailedTurnsAndReset(t *testing.T) {
	reg := NewRegistry()
	var succeedOnce bool
	reg.Register(spinTestTool{name: "probe", fn: func(string) (string, error) {
		if succeedOnce {
			succeedOnce = false
			return "progress", nil
		}
		return "", errors.New("boom")
	}})

	calls := 0
	r := &Runner{
		Tools:                     reg,
		MaxSteps:                  30,
		MaxConsecutiveFailedTurns: DefaultMaxConsecutiveFailed,
		Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
			calls++
			if calls == 4 {
				// 4th turn succeeds -> resets streak before reaching 5!
				succeedOnce = true
			}
			return &llm.Turn{
				ToolCalls: []llm.ToolCall{{
					ID:        fmt.Sprintf("c%d", calls),
					Name:      "probe",
					Arguments: fmt.Sprintf(`{"n":%d}`, calls),
				}},
			}, nil
		}),
	}
	_, err := r.Run(context.Background(), "system", "goal", scope.Scope{})
	if !errors.Is(err, ErrSpinLoop) {
		t.Fatalf("expected ErrSpinLoop after 5 consecutive failed turns post-reset, got %v", err)
	}
	// 3 fails + 1 success (reset) + 5 fails = 9 calls total
	if calls != 9 {
		t.Fatalf("expected 9 calls (3 fails + 1 success + 5 fails), got %d", calls)
	}
}

func TestRunnerStopHookSpinBreakerAndToolReset(t *testing.T) {
	reg := NewRegistry()
	reg.Register(spinTestTool{name: "wait", fn: func(string) (string, error) { return "still running", nil }})

	calls := 0
	r := &Runner{
		Tools:                       reg,
		MaxSteps:                    20,
		MaxConsecutiveStopContinues: DefaultMaxConsecutiveStopLoops,
		Hooks: &hook.Hooks{
			Stop: func(context.Context, hook.StopRequest) hook.StopDecision {
				return hook.StopDecision{Continue: true, Context: "not done yet"}
			},
		},
		Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
			calls++
			if calls == 3 {
				// One real tool call resets consecutiveStopContinues.
				return &llm.Turn{
					ToolCalls: []llm.ToolCall{{ID: "w1", Name: "wait", Arguments: `{}`}},
				}, nil
			}
			return &llm.Turn{Content: "done"}, nil
		}),
	}
	_, err := r.Run(context.Background(), "system", "goal", scope.Scope{})
	if !errors.Is(err, ErrStopLoop) {
		t.Fatalf("expected ErrStopLoop after consecutive stop continuations without tools, got %v", err)
	}
	// calls 1,2 = stop continue (streak 1,2); call 3 = tool (reset); calls 4,5,6 = stop continue (streak 1,2,3); call 7 = streak 4 (>3) -> break!
	if calls != 7 {
		t.Fatalf("expected 7 model calls, got %d", calls)
	}
}
