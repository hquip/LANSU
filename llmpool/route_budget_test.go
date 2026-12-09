package llmpool

import (
	"testing"
	"time"
)

func TestPoolRouteBudgetsExcludesTrippedAndFallsBackToHead(t *testing.T) {
	reg := NewRegistry(nil, nil)
	p := New([]*Member{
		{ID: 1, Name: "primary", Model: "claude-opus-4", WindowTokens: 200000, MaxTokens: 8192},
		{ID: 2, Name: "small", Model: "gpt-4o-mini", WindowTokens: 32000, MaxTokens: 2048},
	}, reg)

	got := p.RouteBudgets()
	if len(got) != 2 || got[0].ContextWindowTokens != 200000 || got[1].ContextWindowTokens != 32000 || got[1].MaxTokens != 2048 {
		t.Fatalf("unexpected healthy budgets: %+v", got)
	}

	// Trip small fallback: only primary remains reachable.
	reg.Restore(2, State{Fails: 3, OpenUntil: time.Now().Add(time.Minute)})
	got = p.RouteBudgets()
	if len(got) != 1 || got[0].Model != "claude-opus-4" {
		t.Fatalf("expected tripped fallback excluded, got %+v", got)
	}

	// Trip primary too: falls back to head matching order().
	reg.Restore(1, State{Fails: 3, OpenUntil: time.Now().Add(time.Minute)})
	got = p.RouteBudgets()
	if len(got) != 1 || got[0].Model != "claude-opus-4" {
		t.Fatalf("expected head fallback when all tripped, got %+v", got)
	}
}
