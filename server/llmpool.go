package server

import (
	"context"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/llmpool"
	"xbai/llm"
)

// LLM 轮询(故障转移)的服务端接线。设计见 docs/LLM轮询设计.md：
//   - 全局激活配置这条路径(agent 未绑定、任务未 pin)才轮询;
//   - 绑定/pin 的路径默认独占该配置,失败即失败(可由 llm_pool_bind_fallback 打开兜底);
//   - 链序 = 激活配置 → 其余按 priority DESC,排除 pool_exclude 的;
//   - 熔断状态进程级共享(s.llmHealth),重建 pool 不清空。

// newLLMHealthRegistry builds the process-wide circuit-breaker registry, mirroring
// state into PG so a cooling-off window survives a restart. Writes are async and
// best-effort — the in-memory copy is authoritative.
func newLLMHealthRegistry(pg *db.DB) *llmpool.Registry {
	if pg == nil {
		return llmpool.NewRegistry(nil, nil)
	}
	persist := func(id int64, st llmpool.State) {
		h := db.LLMHealth{ProfileID: id, Fails: st.Fails, Trips: st.Trips, LastError: st.LastError}
		if !st.OpenUntil.IsZero() {
			t := st.OpenUntil
			h.OpenUntil = &t
		}
		go func() {
			if err := pg.SaveLLMHealth(h); err != nil {
				log.Printf("[llmpool] 熔断状态落库失败: %v", err)
			}
		}()
	}
	forget := func(id int64) {
		go func() { _ = pg.ClearLLMHealth(id) }()
	}
	reg := llmpool.NewRegistry(persist, forget)
	// Restore only windows that haven't expired (LoadLLMHealth filters), so a
	// profile that finished cooling while we were down comes back healthy.
	if rows, err := pg.LoadLLMHealth(); err == nil {
		for _, h := range rows {
			st := llmpool.State{Fails: h.Fails, Trips: h.Trips, LastError: h.LastError, LastAt: h.LastAt}
			if h.OpenUntil != nil {
				st.OpenUntil = *h.OpenUntil
			}
			reg.Restore(h.ProfileID, st)
			log.Printf("[llmpool] 恢复熔断状态: 配置 #%d 冷却至 %s", h.ProfileID, st.OpenUntil.Format(time.RFC3339))
		}
	}
	return reg
}

func newLLMServedLedger(pg *db.DB) func(llmpool.ServedCostRecord) {
	if pg == nil {
		return nil
	}
	host, err := os.Hostname()
	if err != nil || host == "" {
		log.Printf("[llmpool] 无法取得宿主名，未启用成本账本: %v", err)
		return nil
	}
	return func(r llmpool.ServedCostRecord) {
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		if err := pg.InsertLLMHostCost(ctx, db.LLMHostCost{
			Host: host, ProfileID: r.MemberID, ProfileName: r.ProfileName,
			Model: r.Model, Format: r.Format, PricingVersion: r.PricingVersion,
			UsedFallback: r.UsedFallback, UsageMissing: r.UsageMissing, Usage: r.Usage, Cost: r.Cost,
		}); err != nil {
			log.Printf("[llmpool] 配置 #%d 的宿主成本落库失败: %v", r.MemberID, err)
		}
	}
}

const llmCostLedgerQueueCap = 256

// llmCostLedgerWriter offloads llm_host_cost_ledger writes onto a single bounded
// background goroutine so DB stalls never add latency to the LLM hot path.
type llmCostLedgerWriter struct {
	write   func(llmpool.ServedCostRecord)
	ch      chan llmpool.ServedCostRecord
	done    chan struct{}
	mu      sync.Mutex
	closed  bool
	dropped atomic.Int64
}

func newLLMCostLedgerWriter(write func(llmpool.ServedCostRecord), capacity int) *llmCostLedgerWriter {
	if write == nil {
		return nil
	}
	if capacity <= 0 {
		capacity = llmCostLedgerQueueCap
	}
	w := &llmCostLedgerWriter{
		write: write,
		ch:    make(chan llmpool.ServedCostRecord, capacity),
		done:  make(chan struct{}),
	}
	go func() {
		defer close(w.done)
		for rec := range w.ch {
			w.write(rec)
		}
	}()
	return w
}

func (w *llmCostLedgerWriter) Enqueue(r llmpool.ServedCostRecord) {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	select {
	case w.ch <- r:
		w.mu.Unlock()
	default:
		w.mu.Unlock()
		if n := w.dropped.Add(1); n == 1 || n%50 == 0 {
			log.Printf("[llmpool] 宿主成本账本队列已满，已丢弃 %d 条记账事件", n)
		}
	}
}

func (w *llmCostLedgerWriter) Dropped() int64 {
	if w == nil {
		return 0
	}
	return w.dropped.Load()
}

func (w *llmCostLedgerWriter) Close(timeout time.Duration) {
	if w == nil {
		return
	}
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return
	}
	w.closed = true
	close(w.ch)
	w.mu.Unlock()
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	select {
	case <-w.done:
	case <-time.After(timeout):
		log.Printf("[llmpool] 宿主成本账本关闭排空超时(%s)", timeout)
	}
}

// pgLLMHostCosts returns aggregated split-cost ledger totals per host/profile/model.
func (s *Server) pgLLMHostCosts(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database unavailable")
		return
	}
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	if days < 0 {
		days = 0
	}
	if days > 3650 {
		days = 3650
	}
	var since time.Time
	if days > 0 {
		since = time.Now().UTC().AddDate(0, 0, -days)
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	items, err := s.m.pg.SummarizeLLMHostCosts(r.Context(), since, host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	var totalUSD, inputUSD, outputUSD, cacheReadUSD, cacheWriteUSD float64
	var totalCalls, fallbackCalls, estimatedCalls int64
	for _, it := range items {
		totalUSD += it.TotalUSD
		inputUSD += it.InputUSD
		outputUSD += it.OutputUSD
		cacheReadUSD += it.CacheReadUSD
		cacheWriteUSD += it.CacheWriteUSD
		totalCalls += it.Calls
		fallbackCalls += it.FallbackCalls
		estimatedCalls += it.EstimatedCalls
	}
	writeJSON(w, 200, map[string]any{
		"days":                 days,
		"host":                 host,
		"items":                items,
		"total_calls":          totalCalls,
		"fallback_calls":       fallbackCalls,
		"estimated_calls":      estimatedCalls,
		"input_usd":            inputUSD,
		"output_usd":           outputUSD,
		"cache_read_usd":       cacheReadUSD,
		"cache_write_usd":      cacheWriteUSD,
		"total_usd":            totalUSD,
		"dropped_ledger_count": s.llmCostWriter.Dropped(),
	})
}

// poolMember builds one chain member from a profile, reusing the per-profile
// provider cache so every agent pointing at the same profile shares one provider
// (hence one rate limiter). Returns nil when the profile can't be built.
func (s *Server) poolMember(p *db.LLMProfile, rank int) *llmpool.Member {
	return s.poolMemberContext(context.Background(), p, rank)
}

func (s *Server) poolMemberContext(ctx context.Context, p *db.LLMProfile, rank int) *llmpool.Member {
	prov, cfg, ok, _ := s.providerForProfileContext(ctx, p.ID)
	if !ok {
		return nil
	}
	return &llmpool.Member{
		ID: p.ID, Name: p.Name, Model: p.Model, Format: p.Format,
		Priority: p.Priority, Active: p.IsDefault, Rank: rank,
		WindowTokens: cfg.CompactionWindow(), MaxTokens: cfg.MaxTokens, Prov: prov,
	}
}

// poolChain reads the failover chain from the DB. headID/headProv/headCfg describe
// the member that must lead the chain — the globally active profile on the normal
// path, or an explicitly bound one when bound-profile fallback is on. The head is
// passed in (rather than resolved through the cache) so applyLLM's already-built
// provider is reused instead of duplicated.
//
// Returns nil when failover is off or the chain has fewer than two usable members
// — callers then use the bare provider, which is byte-for-byte the old behavior.
func (s *Server) poolChain(headID int64, headProv llm.RequestProvider, headCfg agent.Config) *llmpool.Pool {
	return s.poolChainContext(context.Background(), headID, headProv, headCfg)
}

func (s *Server) poolChainContext(ctx context.Context, headID int64, headProv llm.RequestProvider, headCfg agent.Config) *llmpool.Pool {
	if s.m == nil || s.m.pg == nil || !s.m.LLMPoolEnabled() {
		return nil
	}
	profs, err := s.m.pg.PoolProfilesContext(ctx)
	if err != nil {
		log.Printf("[llmpool] 读取轮询链失败: %v", err)
		return nil
	}
	var head *db.LLMProfile
	for _, p := range profs {
		if p.ID == headID {
			head = p
			break
		}
	}
	if head == nil { // head excluded from the chain (bound + pool_exclude) — still leads
		if p, err := s.m.pg.ProfileByIDContext(ctx, headID); err == nil && p != nil {
			head = p
		} else {
			return nil
		}
	}
	members := []*llmpool.Member{{
		ID: head.ID, Name: head.Name, Model: head.Model, Format: head.Format,
		Priority: head.Priority, Active: head.IsDefault, Rank: llmpool.RankActive,
		WindowTokens: headCfg.CompactionWindow(), MaxTokens: headCfg.MaxTokens, Prov: headProv,
	}}
	for _, p := range profs {
		if p.ID == headID {
			continue
		}
		// The globally active profile outranks the others when it isn't the head
		// (bound-fallback chains), so it stays the first fallback tried.
		rank := p.Priority
		if p.IsDefault {
			rank = llmpool.RankActive - 1
		}
		if m := s.poolMemberContext(ctx, p, rank); m != nil {
			members = append(members, m)
		}
	}
	if len(members) < 2 {
		return nil // nothing to fail over to
	}
	pool := llmpool.New(members, s.llmHealth)
	pool.OnServed = s.llmServedLedger
	return pool
}

// poolForActive wraps the globally-active provider in the failover chain. Returns
// prov unchanged when failover is off or there's nothing to fall back to.
func (s *Server) poolForActive(activeID int64, prov llm.RequestProvider, cfg agent.Config) llm.RequestProvider {
	pool := s.poolChain(activeID, prov, cfg)
	if pool == nil {
		return prov
	}
	names := make([]string, 0, len(pool.Members()))
	for _, m := range pool.Members() {
		names = append(names, m.Name+"/"+m.Model)
	}
	log.Printf("[llmpool] LLM 轮询已启用，链路(%d): %v", len(names), names)
	return pool
}

// poolForBinding wraps a BOUND profile's provider so it falls back to the chain.
// Only active when both the failover master switch and the bound-fallback switch
// are on; otherwise a bound profile stays exclusive (fails hard), which is the
// default and the documented precedence.
func (s *Server) poolForBinding(id int64, prov llm.RequestProvider, cfg agent.Config) llm.RequestProvider {
	return s.poolForBindingContext(context.Background(), id, prov, cfg)
}

func (s *Server) poolForBindingContext(ctx context.Context, id int64, prov llm.RequestProvider, cfg agent.Config) llm.RequestProvider {
	if s.m == nil || !s.m.LLMPoolEnabled() || !s.m.LLMPoolBindFallback() {
		return prov
	}
	if pool := s.poolChainContext(ctx, id, prov, cfg); pool != nil {
		return pool
	}
	return prov
}

// LLMPoolMemberStatus is one chain entry as shown in the UI.
type LLMPoolMemberStatus struct {
	ProfileID string `json:"profile_id"`
	Name      string `json:"name"`
	Model     string `json:"model"`
	Format    string `json:"format"`
	Priority  int    `json:"priority"`
	Active    bool   `json:"active"`   // is the globally-activated profile
	Excluded  bool   `json:"excluded"` // pool_exclude — not a failover target
	// Health: state is "ok" | "degraded" (failing but not tripped) | "tripped".
	State        string `json:"state"`
	Fails        int    `json:"fails"`
	Trips        int    `json:"trips"`
	CooldownSecs int    `json:"cooldown_secs"` // remaining cooling-off seconds; 0 = none
	LastError    string `json:"last_error,omitempty"`
	LastAt       string `json:"last_at,omitempty"`
}

// llmPoolStatus reports the whole picture for the LLM page: whether failover is
// on, the resolved chain order, and each profile's breaker state. Excluded
// profiles are listed too (flagged), so the user can see why one isn't in line.
func (s *Server) llmPoolStatus() map[string]any {
	out := map[string]any{
		"enabled":       false,
		"bind_fallback": false,
		"chain":         []LLMPoolMemberStatus{},
	}
	if s.m == nil || s.m.pg == nil {
		return out
	}
	out["enabled"] = s.m.LLMPoolEnabled()
	out["bind_fallback"] = s.m.LLMPoolBindFallback()

	all, err := s.m.pg.ListProfiles()
	if err != nil {
		return out
	}
	health := s.llmHealth.Snapshot()
	now := time.Now()
	// Chain order: active first, then priority DESC / id ASC — the same ordering
	// PoolProfiles applies, recomputed here so excluded ones can be shown in place.
	chain := make([]LLMPoolMemberStatus, 0, len(all))
	for _, p := range all {
		st := health[p.ID]
		m := LLMPoolMemberStatus{
			ProfileID: i64s(p.ID), Name: p.Name, Model: p.Model, Format: p.Format,
			Priority: p.Priority, Active: p.IsDefault, Excluded: p.PoolExclude,
			State: "ok", Fails: st.Fails, Trips: st.Trips,
			LastError: st.LastError,
		}
		if st.Open() {
			m.State = "tripped"
			m.CooldownSecs = int(st.OpenUntil.Sub(now).Seconds()) + 1
		} else if st.Fails > 0 {
			m.State = "degraded"
		}
		if !st.LastAt.IsZero() {
			m.LastAt = st.LastAt.Format(time.RFC3339)
		}
		chain = append(chain, m)
	}
	sortPoolStatus(chain)
	out["chain"] = chain
	return out
}

// sortPoolStatus orders the status rows exactly like the live chain: active first,
// then priority DESC, then id ASC (the incoming slice is already id-ordered, so a
// stable insertion sort on the first two keys is enough).
func sortPoolStatus(in []LLMPoolMemberStatus) {
	for i := 1; i < len(in); i++ {
		for j := i; j > 0 && poolLess(in[j], in[j-1]); j-- {
			in[j], in[j-1] = in[j-1], in[j]
		}
	}
}

func poolLess(a, b LLMPoolMemberStatus) bool {
	if a.Active != b.Active {
		return a.Active
	}
	return a.Priority > b.Priority
}
