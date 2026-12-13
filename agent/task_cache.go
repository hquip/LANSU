package agent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"lansu/db"
	"xbai/llm"
	acperm "xbai/permission"
	acscope "xbai/scope"
	actool "xbai/tool"
)

const (
	taskProbeCacheMaxEntries = 512
	taskProbeCacheDefaultTTL = 3 * time.Minute
	taskProbeCacheMaxValSize = 128 << 10
)

type taskCacheEntry struct {
	key       string
	worker    string
	value     string
	storedAt  time.Time
	expiresAt time.Time
	hits      int64
	gen       uint64
}

type taskCacheOrderItem struct {
	key string
	gen uint64
}

// TaskProbeCache provides bounded, TTL-scoped cross-worker read-through caching
// within a single task so concurrent workers do not repeat identical read-only
// probes, fingerprints, KB lookups, or API inventory queries.
type TaskProbeCache struct {
	mu      sync.RWMutex
	ttl     time.Duration
	maxSize int
	entries map[string]*taskCacheEntry
	order   []taskCacheOrderItem
	nextGen uint64
	hits    int64
	misses  int64
}

func NewTaskProbeCache(ttl time.Duration, maxSize int) *TaskProbeCache {
	if ttl <= 0 {
		ttl = taskProbeCacheDefaultTTL
	}
	if maxSize <= 0 {
		maxSize = taskProbeCacheMaxEntries
	}
	return &TaskProbeCache{
		ttl:     ttl,
		maxSize: maxSize,
		entries: map[string]*taskCacheEntry{},
	}
}

var (
	taskProbeCachesMu sync.Mutex
	taskProbeCaches   = map[int64]*TaskProbeCache{}
)

// TaskCacheFor returns the shared TaskProbeCache for taskID (creating it lazily).
func TaskCacheFor(taskID int64) *TaskProbeCache {
	if taskID <= 0 {
		return nil
	}
	taskProbeCachesMu.Lock()
	defer taskProbeCachesMu.Unlock()
	c := taskProbeCaches[taskID]
	if c == nil {
		c = NewTaskProbeCache(taskProbeCacheDefaultTTL, taskProbeCacheMaxEntries)
		taskProbeCaches[taskID] = c
	}
	return c
}

// InvalidateTaskProbeCache drops all cached cross-worker probe entries for taskID.
func InvalidateTaskProbeCache(taskID int64) {
	if taskID <= 0 {
		return
	}
	taskProbeCachesMu.Lock()
	delete(taskProbeCaches, taskID)
	taskProbeCachesMu.Unlock()
}

func (c *TaskProbeCache) Stats() (entries int, hits, misses int64) {
	if c == nil {
		return 0, 0, 0
	}
	c.mu.RLock()
	defer c.mu.RUnlock()
	return len(c.entries), c.hits, c.misses
}

func (c *TaskProbeCache) get(key string, now time.Time) (taskCacheEntry, bool) {
	if c == nil {
		return taskCacheEntry{}, false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	ent, ok := c.entries[key]
	if !ok {
		c.misses++
		return taskCacheEntry{}, false
	}
	if now.After(ent.expiresAt) {
		delete(c.entries, key)
		c.misses++
		return taskCacheEntry{}, false
	}
	ent.hits++
	c.hits++
	return *ent, true
}

func (c *TaskProbeCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	clear(c.entries)
	c.order = c.order[:0]
	c.mu.Unlock()
}

func (c *TaskProbeCache) put(key, worker, value string, now time.Time) {
	if c == nil || len(value) == 0 || len(value) > taskProbeCacheMaxValSize {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists {
		if len(c.entries) >= c.maxSize && len(c.order) > 0 {
			evict := len(c.order) / 4
			if evict < 1 {
				evict = 1
			}
			for _, old := range c.order[:evict] {
				if cur, ok := c.entries[old.key]; ok && cur.gen == old.gen {
					delete(c.entries, old.key)
				}
			}
			c.order = append([]taskCacheOrderItem(nil), c.order[evict:]...)
		}
	}
	c.nextGen++
	gen := c.nextGen
	c.order = append(c.order, taskCacheOrderItem{key: key, gen: gen})
	c.entries[key] = &taskCacheEntry{
		key:       key,
		worker:    worker,
		value:     value,
		storedAt:  now,
		expiresAt: now.Add(c.ttl),
		gen:       gen,
	}
}

func canonicalCacheKey(toolName, args string) string {
	var parsed any
	normalized := strings.TrimSpace(args)
	if normalized != "" && json.Unmarshal([]byte(normalized), &parsed) == nil {
		if b, err := json.Marshal(parsed); err == nil {
			normalized = string(b)
		}
	}
	sum := sha256.Sum256([]byte(toolName + "\x00" + normalized))
	return hex.EncodeToString(sum[:16])
}

func isTaskCacheableCall(toolName, args string) bool {
	switch toolName {
	case "fingerprint_target", "fingerprint_assets", "list_api_inventory", "kb_search", "search_vulns", "analyze_storage_bucket":
		return true
	case "batch_probe":
		var a struct {
			Mode   string `json:"mode"`
			Method string `json:"method"`
		}
		if json.Unmarshal([]byte(args), &a) != nil {
			return false
		}
		if strings.EqualFold(strings.TrimSpace(a.Mode), "timing_test") {
			return false
		}
		m := strings.ToUpper(strings.TrimSpace(a.Method))
		return m == "" || m == "GET" || m == "HEAD"
	default:
		return false
	}
}

type cachedProbeTool struct {
	inner  actool.Tool
	cache  *TaskProbeCache
	worker string
}

func (c *cachedProbeTool) Unwrap() actool.Tool { return c.inner }

// WrapToolsWithTaskCache decorates safe, read/probe tools with a shared
// per-task read-through cache so concurrent workers reuse fresh results.
func WrapToolsWithTaskCache(tools []actool.Tool, taskID int64, workerName string) []actool.Tool {
	cache := TaskCacheFor(taskID)
	if cache == nil || len(tools) == 0 {
		return tools
	}
	out := make([]actool.Tool, len(tools))
	for i, t := range tools {
		if t == nil {
			continue
		}
		switch t.Spec().Name {
		case "fingerprint_target", "fingerprint_assets", "list_api_inventory", "kb_search", "search_vulns", "analyze_storage_bucket", "batch_probe":
			out[i] = &cachedProbeTool{inner: t, cache: cache, worker: workerName}
		case "insert_assets", "import_api_contract", "auth_login_identity", "auth_verify_identity":
			out[i] = &cacheInvalidatingTool{inner: t, cache: cache}
		default:
			out[i] = t
		}
	}
	return out
}

type cacheInvalidatingTool struct {
	inner actool.Tool
	cache *TaskProbeCache
}

func (c *cacheInvalidatingTool) Unwrap() actool.Tool { return c.inner }
func (c *cacheInvalidatingTool) Spec() llm.ToolSpec  { return c.inner.Spec() }
func (c *cacheInvalidatingTool) Active() bool        { return c.inner.Active() }
func (c *cacheInvalidatingTool) EffectsFor(args string) acperm.Effects {
	return actool.ToolEffects(c.inner, args)
}
func (c *cacheInvalidatingTool) RiskFor(args string) acperm.Risk {
	if dynamic, ok := actool.UnwrapAs[actool.DynamicRiskTool](c.inner); ok {
		return dynamic.RiskFor(args)
	}
	if static, ok := actool.UnwrapAs[actool.RiskTool](c.inner); ok {
		return static.Risk()
	}
	return acperm.RiskLow
}
func (c *cacheInvalidatingTool) IsConcurrencySafe(args string) bool {
	return actool.ConcurrencySafe(c.inner, args)
}
func (c *cacheInvalidatingTool) Inspect(ctx context.Context, args string, pc acperm.PolicyContext) acperm.CheckResult {
	return actool.Inspect(ctx, c.inner, args, pc)
}
func (c *cacheInvalidatingTool) Call(ctx context.Context, args string, sc acscope.Scope) (string, error) {
	out, err := c.inner.Call(ctx, args, sc)
	if err == nil {
		trimmed := strings.TrimSpace(out)
		if !strings.HasPrefix(trimmed, "error:") && !strings.HasPrefix(trimmed, "blocked:") {
			c.cache.Clear()
		}
	}
	return out, err
}

func (c *cachedProbeTool) Spec() llm.ToolSpec { return c.inner.Spec() }
func (c *cachedProbeTool) Active() bool       { return c.inner.Active() }
func (c *cachedProbeTool) EffectsFor(args string) acperm.Effects {
	return actool.ToolEffects(c.inner, args)
}
func (c *cachedProbeTool) RiskFor(args string) acperm.Risk {
	if dynamic, ok := actool.UnwrapAs[actool.DynamicRiskTool](c.inner); ok {
		return dynamic.RiskFor(args)
	}
	if static, ok := actool.UnwrapAs[actool.RiskTool](c.inner); ok {
		return static.Risk()
	}
	return acperm.RiskLow
}
func (c *cachedProbeTool) IsConcurrencySafe(args string) bool {
	return actool.ConcurrencySafe(c.inner, args)
}
func (c *cachedProbeTool) Inspect(ctx context.Context, args string, pc acperm.PolicyContext) acperm.CheckResult {
	return actool.Inspect(ctx, c.inner, args, pc)
}
func (c *cachedProbeTool) Call(ctx context.Context, args string, sc acscope.Scope) (string, error) {
	name := c.inner.Spec().Name
	if !isTaskCacheableCall(name, args) {
		return c.inner.Call(ctx, args, sc)
	}
	key := canonicalCacheKey(name, args)
	now := time.Now()
	if hit, ok := c.cache.get(key, now); ok {
		ageSec := int(now.Sub(hit.storedAt).Seconds())
		if ageSec < 0 {
			ageSec = 0
		}
		return fmt.Sprintf("[task-shared-cache hit: worker=%s age=%ds]\n%s", hit.worker, ageSec, hit.value), nil
	}
	out, err := c.inner.Call(ctx, args, sc)
	if err == nil {
		trimmed := strings.TrimSpace(out)
		if trimmed != "" && !strings.HasPrefix(trimmed, "error:") && !strings.HasPrefix(trimmed, "blocked:") {
			c.cache.put(key, c.worker, out, time.Now())
		}
	}
	return out, err
}

// phaseDeferredToolNames returns heavy late-stage tools that can be safely
// deferred during bootstrap / early-recon intents (still unlockable on demand
// via SearchExtraTools / ExecuteExtraTool) to keep early-turn schemas slim.
func phaseDeferredToolNames(intent *db.Node, ts *db.ExplorationStore) []string {
	if intent == nil || ts == nil {
		return nil
	}
	facts, _ := ts.ListByKind(db.KindFact, 4)
	return phaseDeferredToolNamesWithFactCount(intent, len(facts))
}

func phaseDeferredToolNamesWithFactCount(intent *db.Node, factCount int) []string {
	if intent == nil || factCount >= 3 {
		return nil
	}
	isBootstrap := strings.EqualFold(strings.TrimSpace(intent.Origin), "bootstrap")
	if !isBootstrap {
		var p struct {
			Kind      string `json:"kind"`
			Bootstrap bool   `json:"bootstrap"`
		}
		_ = json.Unmarshal(intent.Payload, &p)
		isBootstrap = p.Bootstrap || strings.EqualFold(strings.TrimSpace(p.Kind), "bootstrap")
	}
	if !isBootstrap {
		return nil
	}
	candidates := []string{
		"submit_finding_validation",
		"get_finding_validation",
		"verify_claim_fresh_eye",
		"analyze_cloud_credentials",
		"analyze_controlplane_exposure",
		"import_api_contract",
	}
	out := candidates[:0]
	for _, n := range candidates {
		if IsCoreAlwaysVisibleTool(n) {
			continue // high-frequency core tool: keep inline, never phase-defer
		}
		out = append(out, n)
	}
	return out
}

// applyPhaseDeferral registers phase-deferred built-in tools into def.Deferred
// while ensuring they remain unlocked in def.Unlock (when an MCP UnlockSet is
// already active) and discoverable via def.GlobalNames.
func applyPhaseDeferral(tools []actool.Tool, def *DeferredInfo, extraDeferred []string) {
	if def == nil || len(extraDeferred) == 0 {
		return
	}
	existing := make(map[string]bool, len(def.Deferred))
	for _, n := range def.Deferred {
		existing[n] = true
	}
	globalExisting := make(map[string]bool, len(def.GlobalNames))
	for _, n := range def.GlobalNames {
		globalExisting[n] = true
	}
	present := make(map[string]bool, len(tools))
	for _, tl := range tools {
		if tl != nil {
			present[tl.Spec().Name] = true
		}
	}
	for _, n := range extraDeferred {
		if present[n] && !existing[n] {
			def.Deferred = append(def.Deferred, n)
			existing[n] = true
			if def.Unlock != nil {
				def.Unlock.Add(n)
			}
			if !globalExisting[n] {
				def.GlobalNames = append(def.GlobalNames, n)
				globalExisting[n] = true
			}
		}
	}
}

const workerPipelineGuide = `

【单轮管道批处理（RunToolPipeline · ReWOO 提速省 Token）】
当需要连续执行 2–5 个只读检索/探针步骤（例如先 traffic_search / list_api_inventory / Grep / Read 再接 batch_probe）时，优先用单次 RunToolPipeline 提交步骤数组（支持 {{steps.<id>.output}} 链式引用与 extract 过滤），在 Go 引擎内一次跑完并返回汇总结果，把 4–5 轮串行 LLM 往返压缩为 1 轮。`
