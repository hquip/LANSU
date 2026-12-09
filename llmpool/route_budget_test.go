package llmpool

import (
	"context"
	"errors"
	"iter"
	"testing"
	"time"

	"xbai/llm"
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

type poolStubProvider struct {
	err   error
	reply string
	usage llm.TokenUsage
}

func (p poolStubProvider) Complete(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	if p.err != nil {
		return llm.ChatMessage{}, "", llm.TokenUsage{}, p.err
	}
	return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock(p.reply)}), "end_turn", p.usage, nil
}

func (p poolStubProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, u, err := p.Complete(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if !yield(llm.StreamEvent{Type: llm.SETextDelta, Text: msg.Text()}, nil) {
			return
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: u}, nil)
		yield(llm.StreamEvent{Type: llm.SEMessageStop}, nil)
	}
}

func TestPoolFallbackServedCostAndMissingUsageEstimation(t *testing.T) {
	req := llm.CompletionRequest{
		System:   []string{"system instructions"},
		Messages: []llm.ChatMessage{llm.UserText("audit endpoint /api/orders")},
	}

	// Case 1: primary returns 503 -> falls back to secondary with real split cache usage.
	var observed []ServedCostRecord
	p := New([]*Member{
		{ID: 10, Name: "primary-opus", Model: "claude-opus-4", Format: "anthropic", Rank: RankActive, Prov: poolStubProvider{err: errors.New("status 503 overloaded")}},
		{ID: 20, Name: "fallback-sonnet", Model: "claude-sonnet-4-6", Format: "anthropic", Priority: 10, Prov: poolStubProvider{
			reply: "verified finding",
			usage: llm.TokenUsage{Input: 1000, Output: 500, CacheRead: 8000, CacheWrite: 2000},
		}},
	}, NewRegistry(nil, nil))
	p.OnServed = func(rec ServedCostRecord) { observed = append(observed, rec) }

	_, _, _, err := p.Complete(context.Background(), req)
	if err != nil {
		t.Fatalf("expected fallback success, got %v", err)
	}
	last := p.LastServed()
	if last == nil || last.MemberID != 20 || last.Model != "claude-sonnet-4-6" || !last.UsedFallback || last.UsageMissing {
		t.Fatalf("unexpected fallback served record: %+v", last)
	}
	if last.PricingVersion != PricingCatalogVersion || last.Cost.CacheReadUSD <= 0 || last.Cost.CacheWriteUSD <= 0 || last.Cost.TotalUSD <= 0 {
		t.Fatalf("expected versioned split cache pricing, got %+v", last)
	}

	// Case 2: fallback omits usage -> UsageMissing=true with non-zero local token estimation.
	p2 := New([]*Member{
		{ID: 10, Name: "primary-down", Model: "claude-opus-4", Format: "anthropic", Rank: RankActive, Prov: poolStubProvider{err: errors.New("status 429 rate limited")}},
		{ID: 30, Name: "fallback-no-usage", Model: "claude-sonnet-4-6", Format: "anthropic", Priority: 10, Prov: poolStubProvider{
			reply: "response without usage header",
			usage: llm.TokenUsage{},
		}},
	}, NewRegistry(nil, nil))
	for _, err := range p2.Stream(context.Background(), req) {
		if err != nil {
			t.Fatalf("stream fallback failed: %v", err)
		}
	}
	last2 := p2.LastServed()
	if last2 == nil || last2.MemberID != 30 || !last2.UsedFallback || !last2.UsageMissing {
		t.Fatalf("expected fallback missing-usage record, got %+v", last2)
	}
	if last2.Usage.Input <= 0 || last2.Usage.Output <= 0 || last2.Cost.TotalUSD <= 0 {
		t.Fatalf("expected estimated tokens & cost when usage omitted, got %+v", last2)
	}
}
