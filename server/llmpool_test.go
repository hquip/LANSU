package server

import (
	"os"
	"sync/atomic"
	"testing"
	"time"

	"lansu/db"
	"lansu/llmpool"
	"xbai/llm"
)

func TestLLMServedLedgerPersistsHostAndProfileAccounting(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		if os.Getenv("LANSU_TEST_PG_DSN") == "" && os.Getenv("LANSU_PG_DSN") == "" {
			t.Skipf("no isolated test database: %v", err)
		}
		t.Fatal(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer pg.Close()
	host, err := os.Hostname()
	if err != nil {
		t.Fatal(err)
	}
	profileID := time.Now().UnixNano()
	defer pg.Exec(`DELETE FROM llm_host_cost_ledger WHERE host=$1 AND profile_id=$2`, host, profileID)

	save := newLLMServedLedger(pg)
	if save == nil {
		t.Fatal("missing served-cost callback")
	}
	save(llmpool.ServedCostRecord{
		MemberID: profileID, ProfileName: "secondary", Model: "test-model", Format: "openai",
		PricingVersion: llmpool.PricingCatalogVersion, UsedFallback: true, UsageMissing: true,
		Usage: llm.TokenUsage{Input: 123, Output: 456, CacheRead: 789, CacheWrite: 42},
		Cost:  llm.CostBreakdown{InputUSD: 0.125, OutputUSD: 0.25, CacheReadUSD: 0.5, CacheWriteUSD: 1, TotalUSD: 1.875},
	})

	reader, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer reader.Close()
	var name, model, format, version string
	var fallback, estimated bool
	var usage llm.TokenUsage
	var cost llm.CostBreakdown
	err = reader.QueryRow(`
SELECT profile_name, model, format, pricing_version, used_fallback, usage_missing,
       input_tokens, output_tokens, cache_read, cache_write,
       input_usd, output_usd, cache_read_usd, cache_write_usd, total_usd
  FROM llm_host_cost_ledger WHERE host=$1 AND profile_id=$2`, host, profileID).
		Scan(&name, &model, &format, &version, &fallback, &estimated,
			&usage.Input, &usage.Output, &usage.CacheRead, &usage.CacheWrite,
			&cost.InputUSD, &cost.OutputUSD, &cost.CacheReadUSD, &cost.CacheWriteUSD, &cost.TotalUSD)
	if err != nil {
		t.Fatal(err)
	}
	if name != "secondary" || model != "test-model" || format != "openai" ||
		version != llmpool.PricingCatalogVersion || !fallback || !estimated {
		t.Fatalf("unexpected served identity: %q %q %q %q fallback=%t estimated=%t", name, model, format, version, fallback, estimated)
	}
	if usage != (llm.TokenUsage{Input: 123, Output: 456, CacheRead: 789, CacheWrite: 42}) ||
		cost != (llm.CostBreakdown{InputUSD: 0.125, OutputUSD: 0.25, CacheReadUSD: 0.5, CacheWriteUSD: 1, TotalUSD: 1.875}) {
		t.Fatalf("unexpected served accounting: usage=%+v cost=%+v", usage, cost)
	}
}

// The status list drives the "轮询顺序" strip in the UI, so it has to match the
// order PoolProfiles actually runs: active first, then priority DESC, then id ASC
// (input arrives id-ordered, so equal priorities must keep their relative order).
func TestSortPoolStatusMatchesChainOrder(t *testing.T) {
	in := []LLMPoolMemberStatus{
		{ProfileID: "1", Name: "low", Priority: 0},
		{ProfileID: "2", Name: "active", Priority: 0, Active: true},
		{ProfileID: "3", Name: "high", Priority: 10},
		{ProfileID: "4", Name: "mid-a", Priority: 5},
		{ProfileID: "5", Name: "mid-b", Priority: 5},
	}
	sortPoolStatus(in)

	want := []string{"active", "high", "mid-a", "mid-b", "low"}
	for i, w := range want {
		if in[i].Name != w {
			got := make([]string, len(in))
			for j, m := range in {
				got[j] = m.Name
			}
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
}

// The active profile heads the chain no matter how low its own priority is —
// that's the documented precedence, and the UI must not imply otherwise.
func TestActiveProfileHeadsStatusList(t *testing.T) {
	in := []LLMPoolMemberStatus{
		{ProfileID: "1", Name: "loud", Priority: 999},
		{ProfileID: "2", Name: "active", Priority: -5, Active: true},
	}
	sortPoolStatus(in)
	if in[0].Name != "active" {
		t.Fatalf("head = %q, want the active profile regardless of priority", in[0].Name)
	}
}

func TestLLMCostLedgerWriterIsNonBlockingAndFlushesOnClose(t *testing.T) {
	gate := make(chan struct{})
	entered := make(chan struct{}, 1)
	var written atomic.Int64
	w := newLLMCostLedgerWriter(func(r llmpool.ServedCostRecord) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-gate
		written.Add(1)
	}, 2)

	start := time.Now()
	// First item enters the worker and blocks on gate; next 2 fill buffer; 4th drops without blocking.
	w.Enqueue(llmpool.ServedCostRecord{MemberID: 1})
	<-entered
	w.Enqueue(llmpool.ServedCostRecord{MemberID: 2})
	w.Enqueue(llmpool.ServedCostRecord{MemberID: 3})
	w.Enqueue(llmpool.ServedCostRecord{MemberID: 4})
	if elapsed := time.Since(start); elapsed > 200*time.Millisecond {
		t.Fatalf("Enqueue blocked hot path for %v", elapsed)
	}
	if dropped := w.Dropped(); dropped != 1 {
		t.Fatalf("expected 1 dropped overflow record, got %d", dropped)
	}

	close(gate)
	w.Close(2 * time.Second)
	if got := written.Load(); got != 3 {
		t.Fatalf("expected 3 buffered/in-flight records flushed on Close, got %d", got)
	}
}
