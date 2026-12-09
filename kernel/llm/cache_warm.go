package llm

import (
	"context"
	"fmt"
	"sync"
	"time"

	"xbai/config"
)

// CacheWarmingInput captures the exact state needed to decide whether sending
// a tiny keep-alive request before a prompt-cache TTL expires is net cheaper
// than letting the cached prefix expire and paying a full cache-write/cold miss.
type CacheWarmingInput struct {
	// PrefixTokens is the estimated cached static + conversation prefix token count.
	PrefixTokens int
	// IdleDuration is how long since the last model request refreshed the cache.
	IdleDuration time.Duration
	// CacheTTL is the provider's prompt cache TTL (default 5m for Anthropic ephemeral).
	CacheTTL time.Duration
	// WarmBeforeExpiry triggers warming inside this lead window before TTL expires (default 45s).
	WarmBeforeExpiry time.Duration
	// ExpectedFutureTurns estimates remaining turns that will reuse this prefix (>=1).
	ExpectedFutureTurns int
	// Pricing provides split Input/CacheRead/CacheWrite/Output rates.
	Pricing config.Pricing
	// MinPrefixTokens avoids warming tiny prefixes (default 4096).
	MinPrefixTokens int
	// WarmOutputTokens is the tiny output token cost of a keep-alive turn (default 8).
	WarmOutputTokens int
	// WarmsUsed / MaxWarms caps consecutive keep-alive pings during an idle wait.
	WarmsUsed int
	MaxWarms  int
}

// CacheWarmingOutcome explains the deterministic cost-benefit decision.
type CacheWarmingOutcome struct {
	ShouldWarm      bool          `json:"should_warm"`
	Reason          string        `json:"reason"`
	WarmCostUSD     float64       `json:"warm_cost_usd"`
	ColdMissCostUSD float64       `json:"cold_miss_cost_usd"`
	NetSavingsUSD   float64       `json:"net_savings_usd"`
	NextCheckIn     time.Duration `json:"next_check_in"`
}

// EvaluateCacheWarming computes whether warming an active prompt cache before
// TTL expiry saves money compared to allowing a cold cache rewrite on the next
// real turn.
func EvaluateCacheWarming(in CacheWarmingInput) CacheWarmingOutcome {
	ttl := in.CacheTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	lead := in.WarmBeforeExpiry
	if lead <= 0 || lead >= ttl {
		lead = min(45*time.Second, ttl/4)
	}
	minTokens := in.MinPrefixTokens
	if minTokens <= 0 {
		minTokens = 4096
	}
	warmOut := in.WarmOutputTokens
	if warmOut <= 0 {
		warmOut = 8
	}
	maxWarms := in.MaxWarms
	if maxWarms <= 0 {
		maxWarms = 4
	}

	if in.Pricing.Free {
		return CacheWarmingOutcome{ShouldWarm: false, Reason: "route pricing is free"}
	}
	if in.PrefixTokens < minTokens {
		return CacheWarmingOutcome{ShouldWarm: false, Reason: fmt.Sprintf("prefix %d tokens below minimum %d", in.PrefixTokens, minTokens)}
	}
	if in.ExpectedFutureTurns <= 0 {
		return CacheWarmingOutcome{ShouldWarm: false, Reason: "no remaining turns expected"}
	}
	if in.WarmsUsed >= maxWarms {
		return CacheWarmingOutcome{ShouldWarm: false, Reason: fmt.Sprintf("warm cap reached (%d/%d)", in.WarmsUsed, maxWarms)}
	}
	if in.IdleDuration >= ttl {
		return CacheWarmingOutcome{ShouldWarm: false, Reason: "cache TTL already expired"}
	}

	// Calculate keep-alive cost (cache read of prefix + tiny output) vs cold miss
	// (cache write / uncached input rewrite of prefix).
	warmCost := CalculateUsageCost(TokenUsage{
		CacheRead: in.PrefixTokens,
		Output:    warmOut,
	}, in.Pricing).TotalUSD
	coldCost := CalculateUsageCost(TokenUsage{
		CacheWrite: in.PrefixTokens,
	}, in.Pricing).TotalUSD
	// When provider doesn't distinguish cache_read from input, warming can never save money.
	netSavings := coldCost - warmCost
	if netSavings <= 0 {
		return CacheWarmingOutcome{
			ShouldWarm:      false,
			Reason:          "cache warming is not cheaper than cold rewrite under current pricing",
			WarmCostUSD:     warmCost,
			ColdMissCostUSD: coldCost,
			NetSavingsUSD:   netSavings,
		}
	}

	triggerAt := ttl - lead
	if in.IdleDuration < triggerAt {
		return CacheWarmingOutcome{
			ShouldWarm:      false,
			Reason:          "not yet inside pre-expiry warming window",
			WarmCostUSD:     warmCost,
			ColdMissCostUSD: coldCost,
			NetSavingsUSD:   netSavings,
			NextCheckIn:     triggerAt - in.IdleDuration,
		}
	}

	return CacheWarmingOutcome{
		ShouldWarm:      true,
		Reason:          fmt.Sprintf("warming saves ~$%.5f before %s TTL expiry", netSavings, ttl),
		WarmCostUSD:     warmCost,
		ColdMissCostUSD: coldCost,
		NetSavingsUSD:   netSavings,
		NextCheckIn:     triggerAt,
	}
}

// CacheWarmer tracks the last model turn timestamp/prefix size during long
// waits (such as human approval or slow subagent/tool execution) and triggers
// an optional keep-alive callback whenever EvaluateCacheWarming recommends it.
type CacheWarmer struct {
	mu           sync.Mutex
	pricing      config.Pricing
	ttl          time.Duration
	lead         time.Duration
	minTokens    int
	maxWarms     int
	lastActivity time.Time
	prefixTokens int
	warmsUsed    int
	warmFn       func(context.Context) error
	onDecision   func(CacheWarmingOutcome)
}

// CacheWarmerConfig configures a background/on-demand prompt cache warmer.
type CacheWarmerConfig struct {
	Pricing          config.Pricing
	CacheTTL         time.Duration
	WarmBeforeExpiry time.Duration
	MinPrefixTokens  int
	MaxWarms         int
	Warm             func(context.Context) error
	OnDecision       func(CacheWarmingOutcome)
}

func NewCacheWarmer(cfg CacheWarmerConfig) *CacheWarmer {
	return &CacheWarmer{
		pricing:      cfg.Pricing,
		ttl:          cfg.CacheTTL,
		lead:         cfg.WarmBeforeExpiry,
		minTokens:    cfg.MinPrefixTokens,
		maxWarms:     cfg.MaxWarms,
		lastActivity: time.Now(),
		warmFn:       cfg.Warm,
		onDecision:   cfg.OnDecision,
	}
}

// RecordModelTurn resets the idle timer and updates the observed prefix size.
func (w *CacheWarmer) RecordModelTurn(prefixTokens int) {
	if w == nil {
		return
	}
	w.mu.Lock()
	w.lastActivity = time.Now()
	if prefixTokens > 0 {
		w.prefixTokens = prefixTokens
	}
	w.warmsUsed = 0
	w.mu.Unlock()
}

// CheckNow evaluates whether warming is profitable at now (using time.Now() if zero)
// and invokes cfg.Warm if ShouldWarm is true.
func (w *CacheWarmer) CheckNow(ctx context.Context, now time.Time, expectedFutureTurns int) (CacheWarmingOutcome, error) {
	if w == nil {
		return CacheWarmingOutcome{}, nil
	}
	if now.IsZero() {
		now = time.Now()
	}
	w.mu.Lock()
	in := CacheWarmingInput{
		PrefixTokens:        w.prefixTokens,
		IdleDuration:        now.Sub(w.lastActivity),
		CacheTTL:            w.ttl,
		WarmBeforeExpiry:    w.lead,
		ExpectedFutureTurns: expectedFutureTurns,
		Pricing:             w.pricing,
		MinPrefixTokens:     w.minTokens,
		WarmsUsed:           w.warmsUsed,
		MaxWarms:            w.maxWarms,
	}
	warmFn := w.warmFn
	onDec := w.onDecision
	w.mu.Unlock()

	dec := EvaluateCacheWarming(in)
	if onDec != nil {
		onDec(dec)
	}
	if !dec.ShouldWarm || warmFn == nil {
		return dec, nil
	}
	if err := warmFn(ctx); err != nil {
		return dec, err
	}
	w.mu.Lock()
	w.lastActivity = time.Now()
	w.warmsUsed++
	w.mu.Unlock()
	return dec, nil
}

// StartBackground runs a lightweight timer loop that checks CheckNow while ctx
// is alive (e.g. during long human-approval or slow-tool waits) and stops
// immediately when either stop() is called or ctx is cancelled.
func (w *CacheWarmer) StartBackground(ctx context.Context, expectedFutureTurns int) func() {
	if w == nil || ctx == nil {
		return func() {}
	}
	if expectedFutureTurns <= 0 {
		expectedFutureTurns = 2
	}
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		delay := 30 * time.Second
		timer := time.NewTimer(delay)
		defer timer.Stop()
		for {
			select {
			case <-runCtx.Done():
				return
			case <-timer.C:
				dec, _ := w.CheckNow(runCtx, time.Now(), expectedFutureTurns)
				next := dec.NextCheckIn
				if next < 5*time.Second {
					next = 30 * time.Second
				}
				if next > 60*time.Second {
					next = 60 * time.Second
				}
				timer.Reset(next)
			}
		}
	}()
	return func() {
		cancel()
		<-done
	}
}
