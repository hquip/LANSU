package harness

import (
	"context"
	"errors"
	"strings"
	"testing"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

func TestDeferredInvocationPreservesActiveScopeAndRegistryIsolation(t *testing.T) {
	for _, activeAllowed := range []bool{false, true} {
		t.Run(map[bool]string{false: "unauthorized", true: "authorized"}[activeAllowed], func(t *testing.T) {
			operation := &testTool{name: "network_probe", active: true, effects: policy.Effects{policy.EffectNetwork}}
			reg := NewRegistry()
			reg.Register(operation)
			calls := 0
			runner := &Runner{Tools: reg, DeferredToolNames: []string{"network_probe"}, Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
				return policy.Decision{Allowed: true}, nil
			})}
			runner.Provider = llm.ProviderFunc(func(_ context.Context, messages []llm.ChatMessage, specs []llm.ToolSpec) (*llm.Turn, error) {
				calls++
				for _, spec := range specs {
					if spec.Name == "network_probe" {
						t.Fatal("deferred schema leaked")
					}
				}
				if calls == 1 {
					return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "discover", Name: "SearchExtraTools", Arguments: `{"query":"select:network_probe"}`}}}, nil
				}
				if calls == 2 {
					if !strings.Contains(messages[len(messages)-1].Content, "network_probe") {
						t.Fatal("discovery did not find registered tool")
					}
					return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "invoke", Name: "ExecuteExtraTool", Arguments: `{"tool_name":"network_probe","params":{}}`}}}, nil
				}
				return &llm.Turn{Content: "done"}, nil
			})
			if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{ActiveAllowed: activeAllowed}); err != nil {
				t.Fatal(err)
			}
			if operation.called != activeAllowed {
				t.Fatalf("active scope lost: executed=%v allowed=%v", operation.called, activeAllowed)
			}
			if reg.Len() != 1 {
				t.Fatal("run-specific access tools leaked into shared registry")
			}
		})
	}
}

func TestDeferredInvocationRechecksVisibilityAndApproval(t *testing.T) {
	operation := &testTool{name: "writer", effects: policy.Effects{policy.EffectWrite}}
	reg := NewRegistry()
	reg.Register(operation)
	visible := true
	r := &Runner{Tools: reg, DeferredToolNames: []string{"writer"}, VisibleToolNames: func(context.Context) ([]string, error) {
		if visible {
			return []string{"writer"}, nil
		}
		return nil, nil
	}, Approver: policy.DefaultApprover()}
	if err := r.installDeferredTools(); err != nil {
		t.Fatal(err)
	}
	call := llm.ToolCall{Name: "ExecuteExtraTool", Arguments: `{"tool_name":"writer","params":{}}`}
	if out := r.runTool(context.Background(), call, models.Scope{}, 1); !strings.Contains(out, "blocked:") || operation.called {
		t.Fatalf("target approval bypassed: %s", out)
	}
	visible = false
	if out := r.runTool(context.Background(), call, models.Scope{}, 2); !strings.Contains(strings.ToLower(out), "unknown tool") || operation.called {
		t.Fatalf("revoked tool executable: %s", out)
	}
}

func TestSettlementNeverExecutesToolsOrMarksExhaustionSuccessful(t *testing.T) {
	operation := &testTool{name: "writer", effects: policy.Effects{policy.EffectRead}}
	reg := NewRegistry()
	reg.Register(operation)
	turns := 0
	var durable []llm.ChatMessage
	r := &Runner{Tools: reg, MaxSteps: 1, SettlementTurns: 1, FullCheckpoint: func(m []llm.ChatMessage) { durable = m }}
	r.Provider = llm.ProviderFunc(func(_ context.Context, _ []llm.ChatMessage, specs []llm.ToolSpec) (*llm.Turn, error) {
		turns++
		if turns == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "one", Name: "writer", Arguments: `{}`}}}, nil
		}
		if len(specs) != 0 {
			t.Fatal("settlement advertised executable tools")
		}
		return &llm.Turn{Content: "Incomplete: verified one operation; further checks remain."}, nil
	})
	final, err := r.Run(context.Background(), "system", "goal", models.Scope{})
	if !errors.Is(err, ErrMaxSteps) || !strings.Contains(final, "Incomplete") || turns != 2 {
		t.Fatalf("final=%q err=%v turns=%d", final, err, turns)
	}
	if len(durable) == 0 || durable[len(durable)-1].Content != final {
		t.Fatal("settlement summary missing from durable transcript")
	}
}
