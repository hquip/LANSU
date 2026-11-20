package harness

import (
	"context"
	"errors"
	"strings"
	"testing"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

func TestTruncatedTextContinuesButPartialToolBatchNeverExecutes(t *testing.T) {
	turn := 0
	r := &Runner{OutputRecoveryTurns: 2, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		turn++
		if turn == 1 {
			return &llm.Turn{Content: "report prefix ", FinishReason: "length"}, nil
		}
		return &llm.Turn{Content: "tail", FinishReason: "stop"}, nil
	})}
	final, err := r.Run(context.Background(), "system", "report", scope.Scope{})
	if err != nil || final != "report prefix tail" || turn != 2 {
		t.Fatalf("recovery %q %v", final, err)
	}
	probe := &runtimeProbe{name: "mutate", write: true}
	reg := NewRegistry()
	reg.Register(probe)
	r = &Runner{Tools: reg, OutputRecoveryTurns: 2, MaxToolBatchRepairs: -1, Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		return &llm.Turn{FinishReason: "length", ToolCalls: []llm.ToolCall{{ID: "partial", Name: "mutate", Arguments: `{}`}}}, nil
	})}
	if _, err := r.Run(context.Background(), "system", "goal", scope.Scope{}); !errors.Is(err, ErrInvalidToolBatch) {
		t.Fatal("truncated tool call was not rejected", err)
	}
}
func TestPlanningAndSkillUnlockCannotWidenActualApproval(t *testing.T) {
	reg := NewRegistry()
	write := &testTool{name: "writer", effects: permission.Effects{permission.EffectWrite}}
	reg.Register(write)
	planning := permission.NewPlanning(true, func(context.Context, string) (bool, error) { return true, nil })
	r := &Runner{Tools: reg, Planning: planning, Approver: permission.DefaultApprover()}
	if out := r.runTool(context.Background(), llm.ToolCall{Name: "writer", Arguments: `{}`}, scope.Scope{}, 1); !strings.Contains(out, "planning mode") {
		t.Fatal(out)
	}
	if err := planning.Exit(context.Background(), "concrete plan"); err != nil {
		t.Fatal(err)
	}
	if out := r.runTool(context.Background(), llm.ToolCall{Name: "writer", Arguments: `{}`}, scope.Scope{}, 2); !strings.Contains(out, "blocked:") || write.called {
		t.Fatal("plan approval bypassed actual tool approval", out)
	}
	r.SkillToolGates = map[string][]string{"writer": {"skill-id"}}
	if r.toolUnlocked("writer") {
		t.Fatal("gate began unlocked")
	}
	r.instructions.loaded = map[string]bool{"skill-id": true}
	if !r.toolUnlocked("writer") {
		t.Fatal("loaded skill did not unlock")
	}
}
