package harness

import (
	"context"
	"strings"
	"testing"
	"time"

	"xbai/config"
	"xbai/llm"
)

func routedRunner(t *testing.T) *Runner {
	t.Helper()
	p, err := llm.NewRoutingProvider(config.LLMConfig{
		Provider: "openai", Model: "gpt-4o", MaxTokens: 4096, ContextWindowTokens: 128000,
		Routing: &config.RoutingConfig{Fallbacks: []config.ModelRoute{
			{Provider: "openai", Model: "gpt-4o-mini", ContextWindowTokens: 30000, MaxTokens: 1000},
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return &Runner{Provider: p, ContextWindowTokens: 128000, Cfg: config.LLMConfig{Model: "gpt-4o", MaxTokens: 4096}}
}

func TestTokenThresholdUsesTightestRouteOwnLimits(t *testing.T) {
	r := routedRunner(t)
	if want := routeThreshold(30000, 1000); r.tokenThreshold(context.Background()) != want {
		t.Fatalf("threshold = %d, want fallback's own window/max_tokens %d", r.tokenThreshold(context.Background()), want)
	}
}

func TestTokenThresholdIndependentOfLastServingModel(t *testing.T) {
	r := routedRunner(t)
	before := r.tokenThreshold(context.Background())
	r.recordCalibration("gpt-4o-mini", 100, 100)
	if r.tokenThreshold(context.Background()) != before {
		t.Fatal("a fallback answering must not change the next request's budget")
	}
}

func TestCalibrationKeptPerModel(t *testing.T) {
	r := &Runner{ContextWindowTokens: 100000, Cfg: config.LLMConfig{Model: "primary", MaxTokens: 1000}}
	msgs := []llm.ChatMessage{{Role: "user", Content: "hello world, this is a request"}}
	base, _ := r.requestBudget(msgs, nil)
	r.recordCalibration("primary", 300, 100)
	r.recordCalibration("fallback", 100, 100)
	if got, _ := r.requestBudget(msgs, nil); got != base*3 {
		t.Fatalf("estimate = %d, want primary calibration kept (%d)", got, base*3)
	}
}

func TestEachRouteUsesItsOwnCalibration(t *testing.T) {
	r := routedRunner(t)
	msgs := []llm.ChatMessage{{Role: "user", Content: strings.Repeat("word ", 20000)}}
	base, _ := r.requestBudget(msgs, nil)
	// The roomy primary's tokenizer counts 2x; the tight fallback's counts 1x.
	r.recordCalibration("gpt-4o", 2*base, base)
	r.recordCalibration("gpt-4o-mini", base, base)
	estimate, threshold := r.requestBudget(msgs, nil)
	if estimate > threshold {
		t.Fatalf("request fits every route under its own ratio, got estimate %d > threshold %d", estimate, threshold)
	}
}

func TestPlainProviderKeepsConfiguredBudget(t *testing.T) {
	r := &Runner{ContextWindowTokens: 50000, Cfg: config.LLMConfig{MaxTokens: 1000}}
	if r.tokenThreshold(context.Background()) != routeThreshold(50000, 1000) {
		t.Fatal("non-routing provider must use the configured window")
	}
}

func TestCalibrationDoesNotMixModelVersions(t *testing.T) {
	if sameCalibrationModel("claude-opus-4-1-20250805", "claude-opus-4") {
		t.Fatal("Opus 4.1 snapshot must not match Opus 4")
	}
	if !sameCalibrationModel("claude-opus-4-20250514", "claude-opus-4") {
		t.Fatal("dated Opus 4 snapshot must match Opus 4")
	}
}

func TestShrinkTargetsCalibratedBudget(t *testing.T) {
	r := &Runner{ContextWindowTokens: 8000, Cfg: config.LLMConfig{Model: "m", MaxTokens: 1000}}
	var msgs []llm.ChatMessage
	for i := 0; i < 40; i++ {
		msgs = append(msgs, llm.ChatMessage{Role: "user", Content: strings.Repeat("word ", 100)}, llm.ChatMessage{Role: "assistant", Content: strings.Repeat("reply ", 100)})
	}
	r.recordCalibration("m", 3, 1)
	out, changed, err := r.shrinkForTokens(context.Background(), msgs, nil)
	if err != nil {
		t.Fatalf("unexpected shrink error: %v", err)
	}
	if !changed {
		t.Fatal("expected compaction")
	}
	if estimate, threshold := r.requestBudget(r.withStandingInstructions(out), nil); estimate > threshold {
		t.Fatalf("compacted request still over calibrated budget: %d > %d", estimate, threshold)
	}
}

func TestShrinkKeepsTaskThatFitsDespiteDenseToolOutput(t *testing.T) {
	r := &Runner{ContextWindowTokens: 8000, Cfg: config.LLMConfig{Model: "m", MaxTokens: 1000}}
	task := strings.Repeat("a", 12000)
	msgs := []llm.ChatMessage{
		{Role: "user", Content: task},
		{Role: "assistant", ToolCalls: []llm.ToolCall{{ID: "c1", Name: "read", Arguments: "{}"}}},
		{Role: "tool", ToolCallID: "c1", Content: strings.Repeat("字", 2400)},
	}
	r.recordCalibration("m", 2, 1)
	out, _, err := r.shrinkForTokens(context.Background(), msgs, nil)
	if err != nil {
		t.Fatalf("unexpected shrink error: %v", err)
	}
	if len(out) == 0 || out[0].Content != task {
		t.Fatal("task that fits the calibrated budget must survive compaction intact")
	}
}

func TestShrinkForTokensHonorsContextCancellation(t *testing.T) {
	r := &Runner{ContextWindowTokens: 8000, Cfg: config.LLMConfig{Model: "m", MaxTokens: 1000}}
	var msgs []llm.ChatMessage
	for i := 0; i < 40; i++ {
		msgs = append(msgs,
			llm.ChatMessage{Role: "user", Content: strings.Repeat("word ", 100)},
			llm.ChatMessage{Role: "assistant", Content: strings.Repeat("reply ", 100)},
		)
	}
	ctx, cancel := context.WithCancelCause(context.Background())
	sentinel := context.DeadlineExceeded
	cancel(sentinel)

	out, changed, err := r.shrinkForTokens(ctx, msgs, nil)
	if err != sentinel {
		t.Fatalf("err = %v, want %v", err, sentinel)
	}
	if changed {
		t.Fatal("canceled shrinkForTokens must not report compaction")
	}
	if len(out) != len(msgs) {
		t.Fatalf("len(out) = %d, want original %d", len(out), len(msgs))
	}
}

func TestCompactMessagesWithSummarizerHonorsCanceledContext(t *testing.T) {
	var msgs []llm.ChatMessage
	for i := 0; i < 30; i++ {
		msgs = append(msgs,
			llm.ChatMessage{Role: "user", Content: strings.Repeat("u", 200)},
			llm.ChatMessage{Role: "assistant", Content: strings.Repeat("a", 200)},
		)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	called := false
	out, changed := CompactMessagesWithSummarizer(ctx, msgs, 500, true, func(context.Context, string, []llm.ChatMessage) (string, error) {
		called = true
		return "summary", nil
	})
	if called {
		t.Fatal("summarizer must not be called for a canceled context")
	}
	if changed || len(out) != len(msgs) {
		t.Fatalf("expected uncompacted return on canceled ctx, changed=%v len=%d", changed, len(out))
	}
}

type ctxRouteBudgetProvider struct {
	llm.Provider
	seen *context.Context
}

func (p ctxRouteBudgetProvider) RouteBudgets() []llm.RouteBudget {
	return []llm.RouteBudget{{Model: "no-ctx", ContextWindowTokens: 1000, MaxTokens: 100}}
}

func (p ctxRouteBudgetProvider) RouteBudgetsContext(ctx context.Context) []llm.RouteBudget {
	*p.seen = ctx
	return []llm.RouteBudget{{Model: "ctx", ContextWindowTokens: 100000, MaxTokens: 4096}}
}

func TestRouteLimitsPropagateParentDeadline(t *testing.T) {
	var seen context.Context
	r := &Runner{Cfg: config.LLMConfig{Model: "ctx", MaxTokens: 4096}, Provider: ctxRouteBudgetProvider{seen: &seen}}
	parent, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	want, _ := parent.Deadline()
	if threshold := r.tokenThreshold(parent); threshold <= 1000 {
		t.Fatalf("expected the context-aware route budget, got threshold %d", threshold)
	}
	if seen == nil {
		t.Fatal("route budget lookup did not receive the parent context")
	}
	if got, ok := seen.Deadline(); !ok || !got.Equal(want) {
		t.Fatalf("route budget lookup lost the parent deadline: got %v ok=%v want %v", got, ok, want)
	}
}
