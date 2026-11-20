package harness

import (
	"context"
	"errors"
	"testing"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

type visibilityProvider struct {
	turn  func([]llm.ToolSpec) *llm.Turn
	calls int
}

func (p *visibilityProvider) Complete(_ context.Context, _ []llm.ChatMessage, specs []llm.ToolSpec) (*llm.Turn, error) {
	p.calls++
	if p.calls > 1 {
		return &llm.Turn{Content: "done"}, nil
	}
	return p.turn(specs), nil
}

func TestRunnerVisibilityRevocationBeforeApprovalHasZeroEffects(t *testing.T) {
	for _, revokeAt := range []string{"provider", "hook", "approval"} {
		t.Run(revokeAt, func(t *testing.T) {
			allowed := true
			tool := &testTool{name: "read_project_fact", effects: policy.Effects{policy.EffectRead}}
			registry := NewRegistry()
			registry.Register(tool)
			approvals, hooks := 0, 0
			provider := &visibilityProvider{turn: func(specs []llm.ToolSpec) *llm.Turn {
				if len(specs) != 1 {
					t.Fatal("missing request schema")
				}
				if revokeAt == "provider" {
					allowed = false
				}
				return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "read", Name: tool.name, Arguments: "{}"}}}
			}}
			runner := &Runner{Tools: registry, Provider: provider,
				VisibleToolNames: func(context.Context) ([]string, error) {
					if allowed {
						return []string{tool.name}, nil
					}
					return nil, nil
				},
				Hooks: &Hooks{BeforeToolCall: func(context.Context, llm.ToolCall) (bool, string) {
					hooks++
					if revokeAt == "hook" {
						allowed = false
					}
					return false, ""
				}},
				Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
					approvals++
					if revokeAt == "approval" {
						allowed = false
					}
					return policy.Decision{Allowed: true}, nil
				}),
			}
			if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{}); err != nil {
				t.Fatal(err)
			}
			if tool.called {
				t.Fatal("revoked tool executed")
			}
			if revokeAt == "provider" && (hooks != 0 || approvals != 0) || revokeAt == "hook" && approvals != 0 {
				t.Fatal("revoked call reached observers/approval", hooks, approvals)
			}
		})
	}
}

func TestRunnerVisibilityFailureStopsBeforeModel(t *testing.T) {
	expected := errors.New("task revoked")
	provider := &visibilityProvider{}
	runner := &Runner{Provider: provider, VisibleToolNames: func(context.Context) ([]string, error) { return nil, expected }}
	if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{}); !errors.Is(err, expected) || provider.calls != 0 {
		t.Fatal(err, provider.calls)
	}
}
