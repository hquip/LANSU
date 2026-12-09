package session

import (
	"context"
	"testing"

	"xbai/harness"
	"xbai/llm"
)

type routedBudgetProvider struct {
	llm.Provider
	budgets []llm.RouteBudget
}

func (p routedBudgetProvider) RouteBudgets() []llm.RouteBudget { return p.budgets }

func TestFinalBudgetReservesTheOutputCapEachRouteSends(t *testing.T) {
	routes := []llm.RouteBudget{
		{Model: "primary", ContextWindowTokens: 128000, MaxTokens: 16384},
		{Model: "fallback", ContextWindowTokens: 32768, MaxTokens: 2048},
	}
	req := llm.CompletionRequest{
		Messages:  []llm.ChatMessage{{Role: "user", Content: string(make([]byte, 18000*4))}},
		MaxTokens: 16384,
	}
	check := func(prov llm.RequestProvider) error {
		s := &invocation{in: QueryInput{Options: Options{Provider: prov}}}
		return (&modelAdapter{session: s}).checkFinalBudget(context.Background(), req, llm.TurnOverride{}, "", "")
	}

	// A routed Provider sends each route's own cap, so an 18K prompt fits the
	// 32K fallback's 2048 reservation even though the request carries 16384.
	routed := llm.WrapRequestProvider(routedBudgetProvider{Provider: llm.ProviderFunc(nil), budgets: routes})
	if !llm.UsesRouteMaxTokens(routed) {
		t.Fatal("provider adapter must report route-owned max_tokens")
	}
	if err := check(routed); err != nil {
		t.Fatalf("routed provider rejected a prompt that fits every route: %v", err)
	}

	// A request provider sends req.MaxTokens to every route, so the fallback
	// must reserve 16384 and the same prompt no longer fits it.
	err := check(budgetOverride{budgets: routes})
	if !harness.IsContextBudgetError(err) {
		t.Fatalf("request provider must reserve the request's max_tokens, got %v", err)
	}
}

type budgetOverride struct {
	llm.RequestProvider
	budgets []llm.RouteBudget
}

func (p budgetOverride) RouteBudgets() []llm.RouteBudget { return p.budgets }

func TestReservedOutputTokensFallsBack(t *testing.T) {
	cases := []struct {
		route, req int
		routeCaps  bool
		want       int
	}{
		{route: 2048, req: 16384, routeCaps: true, want: 2048},
		{route: 2048, req: 16384, routeCaps: false, want: 16384},
		{route: 0, req: 4096, routeCaps: true, want: 4096},
		{route: 8192, req: 0, routeCaps: false, want: 8192},
	}
	for _, c := range cases {
		got := reservedOutputTokens(llm.RouteBudget{MaxTokens: c.route}, llm.CompletionRequest{MaxTokens: c.req}, c.routeCaps)
		if got != c.want {
			t.Fatalf("reservedOutputTokens(route=%d req=%d caps=%v) = %d, want %d", c.route, c.req, c.routeCaps, got, c.want)
		}
	}
}
