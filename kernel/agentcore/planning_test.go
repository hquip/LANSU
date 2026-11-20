package agentcore

import (
	"context"
	"strings"
	"testing"
	"xbai/config"
	"xbai/harness"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

type planWriteFixture struct{ calls *int }

func (*planWriteFixture) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "write_fixture", Parameters: map[string]any{"type": "object"}}
}
func (*planWriteFixture) Active() bool { return false }
func (*planWriteFixture) Effects() permission.Effects {
	return permission.Effects{permission.EffectWrite}
}
func (t *planWriteFixture) Call(context.Context, string, scope.Scope) (string, error) {
	*t.calls++
	return "written", nil
}
func TestEnginePlanningTransitionsRequireHandlerAndKeepActualApproval(t *testing.T) {
	calls, approvals, turn := 0, 0, 0
	reg := harness.NewRegistry()
	reg.Register(&planWriteFixture{calls: &calls})
	provider := llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		turn++
		if turn == 1 || turn == 3 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "write", Name: "write_fixture", Arguments: `{}`}}}, nil
		}
		if turn == 2 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "approve", Name: "exit_plan_mode", Arguments: `{"plan":"Write the fixture once, then report evidence."}`}}}, nil
		}
		return &llm.Turn{Content: "done"}, nil
	})
	result := Engine{}.Run(context.Background(), Request{LLM: config.LLMConfig{Enabled: true, Model: "fixture"}, Provider: provider, Tools: reg, SystemPrompt: "system", Goal: "write", SessionID: "planning", DataDir: t.TempDir(), PlanningEnabled: true, StartInPlan: true, PlanApprove: func(context.Context, string) (bool, error) {
		approvals++
		if calls != 0 {
			t.Error("write occurred before plan approval")
		}
		return true, nil
	}, Approver: permission.NewTerminalApprover(permission.ModeAuto, nil, nil)})
	if result.Err != nil || result.Planning || calls != 1 || approvals != 1 {
		t.Fatalf("result=%+v calls=%d approvals=%d", result, calls, approvals)
	}
	result = Engine{}.Run(context.Background(), Request{LLM: config.LLMConfig{Enabled: true, Model: "fixture"}, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		return &llm.Turn{Content: "plan"}, nil
	}), SystemPrompt: "system", Goal: "plan", PlanningEnabled: true, StartInPlan: true})
	if !result.Planning || !strings.Contains(result.Final, "Planning only") {
		t.Fatal("planning-only result looked executed")
	}
}
