package subagent

import (
	"testing"

	"xbai/config"
	"xbai/llm"
)

func TestRoleProviderForwardsRouteBudgets(t *testing.T) {
	base, err := llm.NewRoutingProvider(config.LLMConfig{
		Provider: "openai", Model: "gpt-4o", MaxTokens: 4096, ContextWindowTokens: 128000,
		Routing: &config.RoutingConfig{Fallbacks: []config.ModelRoute{{Provider: "openai", Model: "gpt-4o-mini", ContextWindowTokens: 30000, MaxTokens: 1000}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	var p llm.Provider = &roleProvider{base: base, max: 3}
	routes, ok := p.(llm.RouteBudgeter)
	if !ok || len(routes.RouteBudgets()) != 2 || routes.RouteBudgets()[1].ContextWindowTokens != 30000 {
		t.Fatal("roleProvider must forward the inherited router's route budgets")
	}
}

func TestRoleProviderDropsUnreachableFallbacks(t *testing.T) {
	base, err := llm.NewRoutingProvider(config.LLMConfig{
		Provider: "openai", Model: "gpt-4o", MaxTokens: 4096, ContextWindowTokens: 128000,
		Routing: &config.RoutingConfig{Fallbacks: []config.ModelRoute{{Provider: "openai", Model: "gpt-4o-mini", ContextWindowTokens: 30000, MaxTokens: 1000}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	p := &roleProvider{base: base, max: 1}
	if got := p.RouteBudgets(); len(got) != 1 || got[0].Model != "gpt-4o" {
		t.Fatalf("one-call role must only advertise the primary, got %+v", got)
	}
}
