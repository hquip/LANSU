package harness

import (
	"strings"
	"testing"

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
	if want := routeThreshold(30000, 1000); r.tokenThreshold() != want {
		t.Fatalf("threshold = %d, want fallback's own window/max_tokens %d", r.tokenThreshold(), want)
	}
}

func TestTokenThresholdIndependentOfLastServingModel(t *testing.T) {
	r := routedRunner(t)
	before := r.tokenThreshold()
	r.recordCalibration("gpt-4o-mini", 100, 100)
	if r.tokenThreshold() != before {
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
	if r.tokenThreshold() != routeThreshold(50000, 1000) {
		t.Fatal("non-routing provider must use the configured window")
	}
}
