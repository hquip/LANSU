package subagent

import (
	"context"
	"strings"
	"testing"

	"xbai/config"
	"xbai/llm"
	models "xbai/scope"
)

type subagentStubProvider struct{ reply string }

func (p subagentStubProvider) Complete(ctx context.Context, messages []llm.ChatMessage, tools []llm.ToolSpec) (*llm.Turn, error) {
	return &llm.Turn{Content: p.reply, Model: "stub"}, nil
}

func TestSubagentToolDepthLimit(t *testing.T) {
	tool := NewSubagentTool(func(ctx context.Context, req SubagentRequest) (string, error) {
		return "should not run", nil
	}, 1)
	ctx := withSubagentDepth(context.Background(), 1)
	if _, err := tool.Call(ctx, `{"goal":"x"}`, models.Scope{}); err == nil || !strings.Contains(err.Error(), "depth") {
		t.Fatalf("want depth error, got %v", err)
	}
}

func TestSubagentToolSpawn(t *testing.T) {
	gotDepth := -1
	tool := NewSubagentTool(func(ctx context.Context, req SubagentRequest) (string, error) {
		gotDepth = subagentDepth(ctx)
		return "child result", nil
	}, 2)
	out, err := tool.Call(context.Background(), `{"name":"scout","goal":"look around"}`, models.Scope{})
	if err != nil {
		t.Fatalf("call: %v", err)
	}
	if !strings.Contains(out, "child result") || !strings.Contains(out, "scout") {
		t.Fatalf("unexpected output: %s", out)
	}
	if gotDepth != 1 {
		t.Fatalf("want child depth 1, got %d", gotDepth)
	}
}

func TestSubagentToolRequiresGoal(t *testing.T) {
	tool := NewSubagentTool(func(ctx context.Context, req SubagentRequest) (string, error) {
		return "", nil
	}, 2)
	if _, err := tool.Call(context.Background(), `{"name":"x"}`, models.Scope{}); err == nil {
		t.Fatalf("want error for missing goal")
	}
}

func TestInProcessSpawner(t *testing.T) {
	sp := &InProcessSpawner{
		Cfg:      config.LLMConfig{Model: "stub", Temperature: -1},
		Provider: subagentStubProvider{reply: "child done"},
		MaxSteps: 3,
	}
	final, err := sp.Spawn(context.Background(), SubagentRequest{Name: "worker", Goal: "do it", Scope: models.Scope{}})
	if err != nil {
		t.Fatalf("spawn: %v", err)
	}
	if final != "child done" {
		t.Fatalf("want child done, got %q", final)
	}
}
