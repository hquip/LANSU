package session_test

import (
	"context"
	"iter"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xbai/compaction"
	"xbai/dispatch"
	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
)

func TestMaxDurationCountsModelSlotWait(t *testing.T) {
	rt := dispatch.New(dispatch.Limits{Agents: 4, Models: 1, PerEndpoint: 4, Continuous: true}, "")
	baseCtx := dispatch.WithRuntime(context.Background(), rt)

	// Occupy the only shared model slot (simulating another worker/planner holding it).
	_, releaseHeld, err := dispatch.Model(baseCtx)
	if err != nil {
		t.Fatalf("failed to occupy model slot: %v", err)
	}
	defer releaseHeld()

	var modelCalls atomic.Int32
	p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		modelCalls.Add(1)
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("should not run")}), "end_turn", llm.TokenUsage{}, nil
	}}
	conv := session.NewSession(session.Options{
		Provider:               p,
		NonStreaming:           true,
		MaxDuration:            120 * time.Millisecond,
		PermissionMode:         permission.ModeTrusted,
		DisableBackgroundTasks: true,
		MaxTurns:               2,
	})
	defer conv.Close()

	parentCtx, cancel := context.WithTimeout(baseCtx, 3*time.Second)
	defer cancel()

	start := time.Now()
	var terminal *session.Terminal
	for ev, err := range conv.Prompt(parentCtx, "wait for slot") {
		if err != nil {
			t.Fatalf("unexpected iterator error: %v", err)
		}
		if ev.Terminal != nil {
			terminal = ev.Terminal
		}
	}
	elapsed := time.Since(start)
	if terminal == nil || terminal.Reason != session.ReasonTimeout {
		t.Fatalf("terminal = %+v, want ReasonTimeout", terminal)
	}
	if modelCalls.Load() != 0 {
		t.Fatalf("model should not have been called after slot wait exceeded MaxDuration (calls=%d)", modelCalls.Load())
	}
	if elapsed >= time.Second {
		t.Fatalf("slot wait ignored MaxDuration: elapsed=%s", elapsed)
	}
}

func TestMaxDurationSlotWaitSubtractsFromInFlightBudget(t *testing.T) {
	rt := dispatch.New(dispatch.Limits{Agents: 4, Models: 1, PerEndpoint: 4, Continuous: true}, "")
	baseCtx := dispatch.WithRuntime(context.Background(), rt)

	_, releaseHeld, err := dispatch.Model(baseCtx)
	if err != nil {
		t.Fatalf("failed to occupy model slot: %v", err)
	}
	go func() {
		time.Sleep(110 * time.Millisecond)
		releaseHeld()
	}()

	const budget = 260 * time.Millisecond
	var remainingAtCall time.Duration
	var hasDeadline bool
	p := cancelAwareProvider{call: func(ctx context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		var dl time.Time
		dl, hasDeadline = ctx.Deadline()
		remainingAtCall = time.Until(dl)
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("ok")}), "end_turn", llm.TokenUsage{}, nil
	}}
	conv := session.NewSession(session.Options{
		Provider:               p,
		NonStreaming:           true,
		MaxDuration:            budget,
		PermissionMode:         permission.ModeTrusted,
		DisableBackgroundTasks: true,
		MaxTurns:               1,
	})
	defer conv.Close()

	for ev, err := range conv.Prompt(baseCtx, "run after wait") {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ev.Terminal != nil && ev.Terminal.Err != nil {
			t.Fatalf("unexpected terminal error: %v", ev.Terminal.Err)
		}
	}
	if !hasDeadline {
		t.Fatal("expected provider ctx to carry MaxDuration deadline")
	}
	if remainingAtCall > budget-70*time.Millisecond {
		t.Fatalf("expected slot wait (~110ms) to subtract from %s budget, but remaining=%s", budget, remainingAtCall)
	}
}

type routedRequestProvider struct {
	budgets []llm.RouteBudget
	call    func(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error)
}

func (p routedRequestProvider) RouteBudgets() []llm.RouteBudget { return p.budgets }
func (p routedRequestProvider) Complete(ctx context.Context, r llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	return p.call(ctx, r)
}
func (p routedRequestProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestSessionWiresRealTokenBudgetAndRouteBudgets(t *testing.T) {
	// Primary route is 128K (so old ContextWindow*3 = 384KB would NOT compact),
	// while fallback route is 8K tokens (threshold = 8000 - 1000 - 400 = 6600 tokens).
	// A ~28KB dense CJK transcript easily exceeds 8K tokens yet sits far below 384KB.
	var seenTokens int
	var seenCount int
	p := routedRequestProvider{
		budgets: []llm.RouteBudget{
			{Model: "gpt-4o", ContextWindowTokens: 128000, MaxTokens: 4096},
			{Model: "gpt-4o-mini", ContextWindowTokens: 8000, MaxTokens: 1000},
		},
		call: func(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
			seenCount++
			seenTokens = llm.EstimateMessagesTokens(req.Messages)
			return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{Input: seenTokens, Output: 5}, nil
		},
	}

	var history []llm.ChatMessage
	for i := 0; i < 20; i++ {
		history = append(history,
			llm.UserText(strings.Repeat("测试", 250)),
			llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock(strings.Repeat("回复", 250))}),
		)
	}
	rawTokens := llm.EstimateMessagesTokens(history)
	if rawTokens <= 6600 {
		t.Fatalf("fixture should exceed 8K fallback token threshold, got rawTokens=%d", rawTokens)
	}

	history = append(history, llm.UserText("继续"))
	for ev, err := range session.Query(context.Background(), session.QueryInput{
		Options: session.Options{
			Provider:               p,
			NonStreaming:           true,
			Compaction:             &compaction.Config{ContextWindow: 128000},
			MaxTokens:              1000,
			PermissionMode:         permission.ModeTrusted,
			DisableBackgroundTasks: true,
			MaxTurns:               1,
		},
		Messages: history,
	}, session.QueryDeps{}) {
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if ev.Terminal != nil && ev.Terminal.Err != nil {
			t.Fatalf("unexpected terminal error: %v", ev.Terminal.Err)
		}
	}
	if seenCount != 1 {
		t.Fatalf("expected 1 model call, got %d", seenCount)
	}
	// Note req.Messages includes the short prepended session reminder (~50 tokens).
	if seenTokens >= rawTokens || seenTokens > 6800 {
		t.Fatalf("expected route token budget compaction below ~6600 tokens, got seenTokens=%d (raw=%d)", seenTokens, rawTokens)
	}
}
