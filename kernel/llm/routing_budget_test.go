package llm

import (
	"testing"

	"xbai/config"
)

func TestRouteBudgetsResolveDatedFallbackWindow(t *testing.T) {
	p, err := NewRoutingProvider(config.LLMConfig{
		Provider: "openai", Model: "gpt-4o", MaxTokens: 4096, ContextWindowTokens: 128000,
		Routing: &config.RoutingConfig{Fallbacks: []config.ModelRoute{{Provider: "openai", Model: "gpt-4o-2024-08-06", MaxTokens: 1000}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	budgets := p.(RouteBudgeter).RouteBudgets()
	if len(budgets) != 2 || budgets[1].ContextWindowTokens != 128000 || budgets[1].MaxTokens != 1000 {
		t.Fatalf("budgets = %+v", budgets)
	}
}
