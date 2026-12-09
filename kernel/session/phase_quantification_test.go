package session

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"xbai/dispatch"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

type quantifiedBudgetProvider struct {
	llm.RequestProvider
	budgets []llm.RouteBudget
}

func (p quantifiedBudgetProvider) RouteBudgets() []llm.RouteBudget {
	return p.budgets
}

func (p quantifiedBudgetProvider) RouteBudgetsContext(context.Context) []llm.RouteBudget {
	return p.budgets
}

func TestEndToEndBudgetSlotRequestFirstTokenToolQuantification(t *testing.T) {
	// Configure an isolated dispatch runtime with 1 model slot and occupy it for
	// 80ms to verify QueueWaitMS quantifies real slot contention end-to-end.
	rt := dispatch.New(dispatch.Limits{Agents: 2, Models: 1}, t.TempDir())
	ctx := dispatch.WithRuntime(context.Background(), rt)

	_, releaseHold, err := dispatch.Model(ctx)
	if err != nil {
		t.Fatalf("occupy model slot: %v", err)
	}
	go func() {
		time.Sleep(80 * time.Millisecond)
		releaseHold()
	}()

	probeTool := tool.Define(tool.Definition{
		Name:       "slow_probe",
		Schema:     map[string]any{"type": "object"},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Execute: func(_ context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			time.Sleep(40 * time.Millisecond)
			return tool.Text("probe-ok"), nil
		},
	})

	faux := llm.NewFauxProvider(
		llm.FauxStep{
			Model:          "quant-model",
			FirstByteDelay: 35 * time.Millisecond,
			ToolCalls:      []llm.ToolCall{{ID: "tc_1", Name: "slow_probe", Arguments: `{}`}},
			Usage:          llm.TokenUsage{Input: 800, Output: 50, CacheRead: 200},
		},
		llm.FauxStep{
			Model:          "quant-model",
			FirstByteDelay: 35 * time.Millisecond,
			DeltaDelay:     10 * time.Millisecond,
			Deltas:         []string{"quantified-", "answer"},
			Usage:          llm.TokenUsage{Input: 900, Output: 40, CacheRead: 600},
		},
	)

	prov := quantifiedBudgetProvider{
		RequestProvider: faux.RequestProvider(),
		budgets: []llm.RouteBudget{{
			Model:               "quant-model",
			ContextWindowTokens: 64000,
			MaxTokens:           4096,
		}},
	}

	s := NewSession(Options{
		Provider:               prov,
		SystemPrompt:           []string{"You are a quantified test agent."},
		Tools:                  []tool.Tool{probeTool},
		PermissionMode:         permission.ModeTrusted,
		MaxTurns:               4,
		DisableBackgroundTasks: true,
	})
	defer s.Close()

	var term *Terminal
	for ev, err := range s.Prompt(ctx, "run probe and answer") {
		if err != nil {
			t.Fatalf("prompt err: %v", err)
		}
		if ev.Terminal != nil {
			term = ev.Terminal
		}
	}
	if term == nil || term.Text != "quantified-answer" || term.Metrics == nil {
		t.Fatalf("unexpected terminal: %+v", term)
	}

	m := term.Metrics
	if m.LastBudget == nil || m.LastBudget.WindowTokens != 64000 || m.LastBudget.OutputReserve != 4096 || m.LastBudget.ThresholdTokens <= 0 || m.LastBudget.EstimatedTotal <= 0 {
		t.Fatalf("expected populated LastBudget breakdown, got %+v", m.LastBudget)
	}
	if m.Phases.QueueWaitMS < 40 {
		t.Fatalf("expected measurable QueueWaitMS >= 40ms from slot contention, got %dms", m.Phases.QueueWaitMS)
	}
	if m.Phases.FirstTokenMS < 20 {
		t.Fatalf("expected measurable FirstTokenMS >= 20ms, got %dms", m.Phases.FirstTokenMS)
	}
	if m.Phases.ModelMS < m.Phases.FirstTokenMS {
		t.Fatalf("expected ModelMS (%d) >= FirstTokenMS (%d)", m.Phases.ModelMS, m.Phases.FirstTokenMS)
	}
	if m.Phases.ToolMS < 25 {
		t.Fatalf("expected measurable ToolMS >= 25ms, got %dms", m.Phases.ToolMS)
	}

	var sawQueue, sawModel, sawTool bool
	for _, sp := range m.Spans {
		switch sp.Kind {
		case "queue":
			sawQueue = true
		case "model":
			sawModel = true
		case "tool":
			sawTool = true
		}
	}
	if !sawQueue || !sawModel || !sawTool {
		t.Fatalf("expected queue, model, and tool phase spans recorded, got %+v", m.Spans)
	}
}
