package harness

import (
	"context"
	"testing"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

func TestHooksNilSafe(t *testing.T) {
	var h *Hooks
	// None of these must panic on a nil receiver.
	h.RunBeforeModel(context.Background(), 1)
	h.RunAfterModel(context.Background(), 1, &llm.Turn{}, nil)
	if block, reason := h.RunBeforeTool(context.Background(), llm.ToolCall{}); block || reason != "" {
		t.Fatalf("nil hooks must not block: block=%v reason=%q", block, reason)
	}
	h.RunAfterTool(context.Background(), llm.ToolCall{}, "result")
}

func TestHooksObserveModelAndTool(t *testing.T) {
	provider := &sequenceProvider{toolName: "writer", toolArgs: `{"path":"a.txt"}`}
	tool := &testTool{name: "writer", effects: policy.Effects{policy.EffectRead}}
	registry := NewRegistry()
	registry.Register(tool)

	var beforeModel, afterModel, beforeTool, afterTool int
	var lastResult string
	runner := &Runner{
		Provider: provider,
		Tools:    registry,
		Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
			return policy.Decision{Allowed: true}, nil
		}),
		Hooks: &Hooks{
			BeforeModel: func(context.Context, int) { beforeModel++ },
			AfterModel: func(_ context.Context, _ int, turn *llm.Turn, err error) {
				afterModel++
				if err == nil && turn == nil {
					t.Error("afterModel: success reported nil turn")
				}
			},
			BeforeToolCall: func(_ context.Context, call llm.ToolCall) (bool, string) {
				beforeTool++
				return false, ""
			},
			AfterToolCall: func(_ context.Context, _ llm.ToolCall, result string) {
				afterTool++
				lastResult = result
			},
		},
	}
	final, err := runner.Run(context.Background(), "system", "goal", models.Scope{})
	if err != nil || final != "DONE" {
		t.Fatalf("final=%q err=%v", final, err)
	}
	if !tool.called {
		t.Fatal("tool was not executed")
	}
	if beforeModel != 2 || afterModel != 2 {
		t.Fatalf("model hooks: before=%d after=%d (want 2/2)", beforeModel, afterModel)
	}
	if beforeTool != 1 || afterTool != 1 {
		t.Fatalf("tool hooks: before=%d after=%d (want 1/1)", beforeTool, afterTool)
	}
	if lastResult != "TOOL_OK" {
		t.Fatalf("afterToolCall result = %q, want TOOL_OK", lastResult)
	}
}

func TestHooksBlockToolCall(t *testing.T) {
	provider := &sequenceProvider{toolName: "writer", toolArgs: `{"path":"a.txt"}`}
	tool := &testTool{name: "writer", effects: policy.Effects{policy.EffectWrite}}
	registry := NewRegistry()
	registry.Register(tool)

	var blocked Step
	runner := &Runner{
		Provider: provider,
		Tools:    registry,
		Emit: func(step Step) {
			if step.Kind == StepBlocked {
				blocked = step
			}
		},
		Hooks: &Hooks{
			BeforeToolCall: func(context.Context, llm.ToolCall) (bool, string) {
				return true, "policy says no"
			},
		},
	}
	final, err := runner.Run(context.Background(), "system", "goal", models.Scope{})
	if err != nil || final != "DONE" {
		t.Fatalf("final=%q err=%v", final, err)
	}
	if tool.called {
		t.Fatal("tool executed despite hook veto")
	}
	if blocked.Text != "blocked by hook: policy says no" {
		t.Fatalf("blocked step text = %q", blocked.Text)
	}
	if m := runner.Metrics(); m.Tools["writer"].Blocked != 1 {
		t.Fatalf("blocked count = %d, want 1", m.Tools["writer"].Blocked)
	}
}
