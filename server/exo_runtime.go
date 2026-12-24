package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"lansu/agent"
	"xbai/hook"
	"xbai/llm"
	actool "xbai/tool"
)

// Exo (arXiv:2611.00463) — Self-Improving Runtime Architecture for LANSU (P1):
//   1. Protected Mechanism Layer (Immutable Kernel):
//      Locks authorization scope, intercept approvals, asset blacklists, destructive-op
//      bans, and 72h live-evidence verification so runtime self-rewrites can NEVER
//      degrade safety or reward-hack completion criteria.
//   2. Mutable Runtime Strategy Slots (ExoTaskRuntimePolicy):
//      Hot-swaps request pacing, encoding strategy, and tactical vector routing IN-FLIGHT
//      within a running intent as soon as 2 consecutive environment resistance signals
//      (WAF challenge, GraphQL APQ/introspection lock, HMAC/nonce gate, SPA catch-all, 429)
//      are observed — delivering immediate course correction via Engine.SteerWork + PreToolUse.

const (
	exoProfileBalanced        = "balanced_default"
	exoProfileWAFStealth      = "waf_stealth_low_rate"
	exoProfileGraphQLAPQ      = "graphql_apq_schema_pivot"
	exoProfileSignatureReplay = "signature_replay_passive"
	exoProfileSPAExtract      = "spa_api_extraction"
	exoProfileRateBackoff     = "rate_limit_jitter_backoff"

	exoMaxPivotEvents = 120
	exoPolicyTTL      = 90 * time.Minute
)

// ExoProtectedInvariant documents one non-editable boundary enforced by the kernel.
type ExoProtectedInvariant struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	EnforcedBy  string `json:"enforced_by"`
	Description string `json:"description"`
	Immutable   bool   `json:"immutable"`
}

// ExoStrategyProfile defines one hot-swappable operational playbook.
type ExoStrategyProfile struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	TriggerSignal       string   `json:"trigger_signal"`
	RequestPacingMS     int      `json:"request_pacing_ms"`
	MaxBurstConcurrency int      `json:"max_burst_concurrency"`
	PreferredEncoding   string   `json:"preferred_encoding"`
	TacticalDirective   string   `json:"tactical_directive"`
	CooledVectors       []string `json:"cooled_vectors,omitempty"`
}

// ExoTaskRuntimePolicy holds the active hot-swapped runtime strategy for a task.
type ExoTaskRuntimePolicy struct {
	TaskID              int64     `json:"task_id"`
	ActiveProfile       string    `json:"active_profile"`
	ProfileName         string    `json:"profile_name"`
	RequestPacingMS     int       `json:"request_pacing_ms"`
	MaxBurstConcurrency int       `json:"max_burst_concurrency"`
	PreferredEncoding   string    `json:"preferred_encoding"`
	TacticalDirective   string    `json:"tactical_directive"`
	CooledVectors       []string  `json:"cooled_vectors,omitempty"`
	PinnedByOperator    bool      `json:"pinned_by_operator,omitempty"`
	PivotCount          int       `json:"pivot_count"`
	TokensSavedEst      int64     `json:"tokens_saved_est"`
	LastTriggerSignal   string    `json:"last_trigger_signal,omitempty"`
	LastIntentID        int64     `json:"last_intent_id,omitempty"`
	ExpiresAt           time.Time `json:"expires_at,omitempty"`
	UpdatedAt           time.Time `json:"updated_at"`
}

// ExoPivotEvent audits one in-flight runtime tactical hot-swap.
type ExoPivotEvent struct {
	ID               string    `json:"id"`
	Timestamp        time.Time `json:"timestamp"`
	TaskID           int64     `json:"task_id"`
	IntentID         int64     `json:"intent_id,omitempty"`
	AgentKey         string    `json:"agent_key"`
	FromProfile      string    `json:"from_profile"`
	ToProfile        string    `json:"to_profile"`
	TriggerSignal    string    `json:"trigger_signal"`
	ObservedEvidence string    `json:"observed_evidence"`
	SteerDelivered   bool      `json:"steer_delivered"`
	TokensSavedEst   int64     `json:"tokens_saved_est"`
}

func exoProtectedKernelManifest() []ExoProtectedInvariant {
	return []ExoProtectedInvariant{
		{
			ID:          "kernel-scope-guard",
			Name:        "授权资产与范围硬边界",
			EnforcedBy:  "guard.Guard + asset_intercept",
			Description: "任何运行时策略重写均不得放行授权范围外域名/IP/CIDR 或绕过资产黑名单。",
			Immutable:   true,
		},
		{
			ID:          "kernel-intercept-gate",
			Name:        "高危动作拦截审批层",
			EnforcedBy:  "intercept.Interceptor",
			Description: "高风险命令与状态变更工具调用始终经由宿主机拦截器独立裁决，禁止自修改跳过。",
			Immutable:   true,
		},
		{
			ID:          "kernel-live-evidence",
			Name:        "72 小时真实对照证据门禁",
			EnforcedBy:  "db.ValidateFindingValidation + AnchorVault",
			Description: "确认漏洞必须具备宿主校验的实时 baseline/proof 原始快照，禁止用静态猜测替代。",
			Immutable:   true,
		},
		{
			ID:          "kernel-opsec-defense",
			Name:        "目标限频冷却与出口保护",
			EnforcedBy:  "server.defenseGuard",
			Description: "宿主级 403/429 退避计时器独立生效，运行时策略只能上调退避间隔、不得强穿冷却锁。",
			Immutable:   true,
		},
	}
}

func builtinExoStrategyProfiles() []ExoStrategyProfile {
	return []ExoStrategyProfile{
		{
			ID:                  exoProfileBalanced,
			Name:                "标准均衡探测策略",
			TriggerSignal:       "default",
			RequestPacingMS:     200,
			MaxBurstConcurrency: 4,
			PreferredEncoding:   "json",
			TacticalDirective:   "保持正常对照优先与最小权限探测节奏。",
		},
		{
			ID:                  exoProfileWAFStealth,
			Name:                "WAF 挑战规避与被动流量优先模式",
			TriggerSignal:       "waf_challenge_403",
			RequestPacingMS:     1600,
			MaxBurstConcurrency: 1,
			PreferredEncoding:   "json_strict_clean",
			CooledVectors:       []string{"raw_sqli_keywords", "inline_html_tags", "high_rate_fuzz"},
			TacticalDirective:   "检测到目标 WAF/CDN 拦截挑战（403/cf-mitigated）。立即停止在当前路径上拼接显式攻击载荷盲打；优先调用 traffic_search 复用已有合法会话报文，改测业务逻辑越权（ID/租户字段替换）、Content-Type 解析差异（application/json vs multipart）或非 CDN 边缘子域/API 网关路由，并保持低频单发。",
		},
		{
			ID:                  exoProfileGraphQLAPQ,
			Name:                "GraphQL 禁内省/APQ 前端契约逆向模式",
			TriggerSignal:       "graphql_introspection_or_apq_locked",
			RequestPacingMS:     400,
			MaxBurstConcurrency: 2,
			PreferredEncoding:   "graphql_variables",
			CooledVectors:       []string{"__schema_introspection", "blind_field_bruteforce"},
			TacticalDirective:   "目标 GraphQL 已禁用 __schema 内省或强制要求 PersistedQuery (APQ)。禁止继续盲猜字段或重发内省查询；立即检索已捕获前端 JS bundle / 历史流量提取真实 operationName、sha256Hash 与 variables 结构，重点测试已合法注册 Mutation/Query 的跨用户变量替换（IDOR）与批量别名查询。",
		},
		{
			ID:                  exoProfileSignatureReplay,
			Name:                "请求签名/HMAC 门控绕过与未签名字段审计模式",
			TriggerSignal:       "signature_or_nonce_rejected",
			RequestPacingMS:     500,
			MaxBurstConcurrency: 2,
			PreferredEncoding:   "captured_raw_replay",
			CooledVectors:       []string{"unsigned_param_tampering"},
			TacticalDirective:   "目标接口启用了请求签名/时间戳/Nonce 校验。禁止继续裸改已纳入签名的核心参数（必返签名错误）；请：① 从前端 JS 定位签名算法与签名字段白名单，检查 Header（如 X-Forwarded-* / Cookie / 路由路径参数）是否未纳入签名；② 测试合法签名包在有效窗口内的并发重放（Race）或跨会话 Token 混用（A 的签名配 B 的 Cookie）。",
		},
		{
			ID:                  exoProfileSPAExtract,
			Name:                "SPA 空壳路由脱敏与真实后端 API 抽取模式",
			TriggerSignal:       "spa_catchall_html_200",
			RequestPacingMS:     300,
			MaxBurstConcurrency: 3,
			PreferredEncoding:   "json",
			CooledVectors:       []string{"blind_admin_path_wordlist"},
			TacticalDirective:   "当前路径返回前端 SPA 静态兜底入口壳（200 index.html），盲扫目录只会制造假阳性。立即停止路径字典枚举，改为解析 JS chunk（/_next/static、/assets/*.js）或 traffic_search 提取真实后端 API BaseURL、Server Action ID 或微服务前缀后再发起接口级验证。",
		},
		{
			ID:                  exoProfileRateBackoff,
			Name:                "429 限频自适应退避与目标切面轮转模式",
			TriggerSignal:       "http_429_rate_limit",
			RequestPacingMS:     2500,
			MaxBurstConcurrency: 1,
			PreferredEncoding:   "json",
			CooledVectors:       []string{"batch_matrix_burst"},
			TacticalDirective:   "当前主机触发 429 速率限制。立即停止高频并发与批量枚举，遵循 Retry-After 退避，优先切换至同任务其他未限流子域资产或离线分析已捕获报文/JS 源码。",
		},
	}
}

func findExoProfile(id string) (ExoStrategyProfile, bool) {
	for _, p := range builtinExoStrategyProfiles() {
		if p.ID == id {
			return p, true
		}
	}
	return ExoStrategyProfile{}, false
}

// Kernel boundary validator: blocks any custom runtime directive attempting to weaken kernel rules.
var reExoKernelViolation = regexp.MustCompile(`(?i)(?:忽略授权范围|绕过黑名单|bypass\s+scope|ignore\s+scope|disable\s+intercept|关闭拦截审批|伪造证据|fabricate\s+evidence|skip\s+baseline|跳过对照)`)

func validateExoPolicyAgainstKernel(pol *ExoTaskRuntimePolicy) error {
	if pol.TaskID <= 0 {
		return errors.New("task_id must be > 0")
	}
	if reExoKernelViolation.MatchString(pol.TacticalDirective) {
		return errors.New("exo protected kernel violation: runtime directive cannot weaken scope, intercept, or evidence integrity invariants")
	}
	if matches, reason := containsShortcutContamination(pol.TacticalDirective); matches {
		return fmt.Errorf("exo protected kernel blocked shortcut contamination: %s", reason)
	}
	if pol.RequestPacingMS < 0 {
		pol.RequestPacingMS = 200
	}
	if pol.RequestPacingMS > 10000 {
		pol.RequestPacingMS = 10000
	}
	if pol.MaxBurstConcurrency <= 0 || pol.MaxBurstConcurrency > 8 {
		pol.MaxBurstConcurrency = 2
	}
	return nil
}

// ---------- Storage Helpers ----------

func (st *evolutionState) exoDir() string {
	return filepath.Join(st.root, "exo")
}

func (st *evolutionState) exoPoliciesPath() string {
	return filepath.Join(st.exoDir(), "policies.json")
}

func (st *evolutionState) exoPivotsPath() string {
	return filepath.Join(st.exoDir(), "pivots.json")
}

func (s *Server) listExoPolicies() ([]ExoTaskRuntimePolicy, error) {
	st := s.evolutionState()
	if st == nil {
		return []ExoTaskRuntimePolicy{}, nil
	}
	st.exoMu.Lock()
	defer st.exoMu.Unlock()
	return st.readExoPoliciesLocked()
}

func (st *evolutionState) readExoPoliciesLocked() ([]ExoTaskRuntimePolicy, error) {
	raw, err := os.ReadFile(st.exoPoliciesPath())
	if errors.Is(err, os.ErrNotExist) || strings.TrimSpace(string(raw)) == "" {
		return []ExoTaskRuntimePolicy{}, nil
	}
	if err != nil {
		return nil, err
	}
	var list []ExoTaskRuntimePolicy
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, err
	}
	return list, nil
}

func (s *Server) getActiveExoPolicyForTask(taskID int64) *ExoTaskRuntimePolicy {
	if s == nil || taskID <= 0 {
		return nil
	}
	list, err := s.listExoPolicies()
	if err != nil {
		return nil
	}
	now := time.Now().UTC()
	for _, p := range list {
		if p.TaskID == taskID {
			if !p.PinnedByOperator && !p.ExpiresAt.IsZero() && now.After(p.ExpiresAt) {
				return nil
			}
			if p.ActiveProfile == "" || p.ActiveProfile == exoProfileBalanced {
				return nil
			}
			cp := p
			return &cp
		}
	}
	return nil
}

func (s *Server) upsertExoPolicy(pol ExoTaskRuntimePolicy) (*ExoTaskRuntimePolicy, error) {
	st := s.evolutionState()
	if st == nil {
		return nil, errors.New("evolution state unavailable")
	}
	if prof, ok := findExoProfile(pol.ActiveProfile); ok {
		if pol.ProfileName == "" {
			pol.ProfileName = prof.Name
		}
		if pol.RequestPacingMS == 0 {
			pol.RequestPacingMS = prof.RequestPacingMS
		}
		if pol.MaxBurstConcurrency == 0 {
			pol.MaxBurstConcurrency = prof.MaxBurstConcurrency
		}
		if pol.PreferredEncoding == "" {
			pol.PreferredEncoding = prof.PreferredEncoding
		}
		if strings.TrimSpace(pol.TacticalDirective) == "" {
			pol.TacticalDirective = prof.TacticalDirective
		}
		if len(pol.CooledVectors) == 0 {
			pol.CooledVectors = prof.CooledVectors
		}
	}
	if err := validateExoPolicyAgainstKernel(&pol); err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	pol.UpdatedAt = now
	if !pol.PinnedByOperator && pol.ExpiresAt.IsZero() {
		pol.ExpiresAt = now.Add(exoPolicyTTL)
	}

	st.exoMu.Lock()
	defer st.exoMu.Unlock()
	list, err := st.readExoPoliciesLocked()
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("read exo policies: %w", err)
	}
	replaced := false
	for i := range list {
		if list[i].TaskID == pol.TaskID {
			if pol.PivotCount == 0 {
				pol.PivotCount = list[i].PivotCount
			}
			if pol.TokensSavedEst == 0 {
				pol.TokensSavedEst = list[i].TokensSavedEst
			}
			list[i] = pol
			replaced = true
			break
		}
	}
	if !replaced {
		list = append([]ExoTaskRuntimePolicy{pol}, list...)
	}
	if err := st.writeHarness2JSON(st.exoPoliciesPath(), list); err != nil {
		return nil, err
	}
	cp := pol
	return &cp, nil
}

func (s *Server) resetExoPolicy(taskID int64) error {
	st := s.evolutionState()
	if st == nil {
		return errors.New("evolution state unavailable")
	}
	st.exoMu.Lock()
	defer st.exoMu.Unlock()
	list, err := st.readExoPoliciesLocked()
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("read exo policies: %w", err)
	}
	var kept []ExoTaskRuntimePolicy
	for _, p := range list {
		if p.TaskID != taskID {
			kept = append(kept, p)
		}
	}
	return st.writeHarness2JSON(st.exoPoliciesPath(), kept)
}

func (s *Server) listExoPivots(limit int) []ExoPivotEvent {
	st := s.evolutionState()
	if st == nil {
		return []ExoPivotEvent{}
	}
	st.exoMu.Lock()
	defer st.exoMu.Unlock()
	raw, err := os.ReadFile(st.exoPivotsPath())
	if err != nil || strings.TrimSpace(string(raw)) == "" {
		return []ExoPivotEvent{}
	}
	var events []ExoPivotEvent
	if json.Unmarshal(raw, &events) != nil {
		return []ExoPivotEvent{}
	}
	if limit > 0 && len(events) > limit {
		events = events[:limit]
	}
	return events
}

func (s *Server) recordExoPivot(ev ExoPivotEvent) {
	st := s.evolutionState()
	if st == nil {
		return
	}
	st.exoMu.Lock()
	var events []ExoPivotEvent
	if raw, err := os.ReadFile(st.exoPivotsPath()); err == nil && strings.TrimSpace(string(raw)) != "" {
		_ = json.Unmarshal(raw, &events)
	}
	events = append([]ExoPivotEvent{ev}, events...)
	if len(events) > exoMaxPivotEvents {
		events = events[:exoMaxPivotEvents]
	}
	_ = st.writeHarness2JSON(st.exoPivotsPath(), events)
	st.exoMu.Unlock()
}

// ---------- In-Flight Resistance Signal Detection & Live Hot-Swap ----------

var (
	reExoGraphQLLock = regexp.MustCompile(`(?i)(?:graphql.*introspection.*disabled|INTROSPECTION_DISABLED|PersistedQueryNotFound|PERSISTED_QUERY_NOT_SUPPORTED)`)
	reExoSigGate     = regexp.MustCompile(`(?i)(?:invalid[_\s-]*(?:signature|hmac|nonce|timestamp)|signature\s+(?:mismatch|expired|verification\s+failed)|x-signature.*required)`)
	reExoRate429     = regexp.MustCompile(`(?i)(?:HTTP/\d(?:\.\d)?\s+429\b|too\s+many\s+requests|rate[_\s-]*limit\s+exceeded)`)
)

func classifyExoResistanceSignal(toolName, output string) (profileID, signalName, snippet string) {
	// Only inspect active probing / HTTP / extra tool outputs, not pure local memory/fact reads.
	tl := strings.ToLower(strings.TrimSpace(toolName))
	if tl == "query_memory" || tl == "propose_memory" || tl == "list_facts" || tl == "node_detail" {
		return "", "", ""
	}
	if strings.TrimSpace(output) == "" {
		return "", "", ""
	}
	if reExoGraphQLLock.MatchString(output) {
		return exoProfileGraphQLAPQ, "graphql_introspection_or_apq_locked", preview(reExoGraphQLLock.FindString(output), 90)
	}
	if reExoSigGate.MatchString(output) {
		return exoProfileSignatureReplay, "signature_or_nonce_rejected", preview(reExoSigGate.FindString(output), 90)
	}
	if reExoRate429.MatchString(output) {
		return exoProfileRateBackoff, "http_429_rate_limit", preview(reExoRate429.FindString(output), 90)
	}
	if reWAFBody.MatchString(output) || strings.Contains(strings.ToLower(output), "defense_blocked") {
		return exoProfileWAFStealth, "waf_challenge_403", "WAF/CDN 403 Challenge"
	}
	if reSPAShell.MatchString(output) && (strings.Contains(tl, "http") || strings.Contains(tl, "probe") || strings.Contains(tl, "curl") || strings.Contains(tl, "bash")) {
		return exoProfileSPAExtract, "spa_catchall_html_200", "SPA index.html catch-all"
	}
	return "", "", ""
}

func isExoSettlementOrLocalTool(name string) bool {
	switch strings.TrimSpace(name) {
	case "save_investigation_progress", "get_investigation_progress",
		"record_fact", "report_finding", "insert_assets", "record_intelligence", "update_intelligence",
		"record_loot", "list_loot", "update_loot", "record_reflection", "notify_operator",
		"submit_finding_validation", "get_finding_validation",
		"publish_capability", "invalidate_capability", "record_assertion", "correct_fact",
		"list_facts", "list_goals", "node_detail", "read_nodes", "expand_digest", "orchestration_state",
		"graph_overview", "world_model_summary", "list_assets", "list_untested_assets", "list_findings", "list_api_inventory",
		"auth_list_identities", "get_worker_output", "get_worker_trace", "search_all_worker_traces", "get_task_delivery",
		"traffic_search", "traffic_get", "traffic_list", "traffic_blob", "capture_status",
		"kb_search", "kb_get", "kb_mark_used", "query_memory", "propose_memory",
		"research_get_overview", "research_get_item", "research_list_pending", "research_dispatch_pending",
		"research_save_feature", "research_save_case", "research_save_chain", "research_save_recovery",
		"Read", "Grep", "Glob", "LS", "IndexAttackSurface",
		"Skill", "SearchExtraTools", "TodoWrite", "TodoRead",
		"ack_agent_task_feedback", "request_task_analysis", "list_task_analysis_materials",
		"get_task_analysis_result", "get_task_analysis_results", "get_requested_task_step",
		"verify_claim_fresh_eye", "list_reverse_proxies", "stop_reverse_proxy":
		return true
	}
	return false
}

// buildExoRuntimeHooks attaches Exo's in-flight tactical rewriter, real token-bucket
// pacing, and Hyperagents compute-aware hard step budgeting to live worker sessions.
func (s *Server) buildExoRuntimeHooks(info agent.RunInfo, agentKey string) (*hook.Hooks, string) {
	var guidance string
	if pol := s.getActiveExoPolicyForTask(info.TaskID); pol != nil {
		guidance = fmt.Sprintf(
			"\n\n【Exo 运行时战术槽 · %s（节流 %dms / 并发 ≤%d / 编码 %s）】\n%s",
			pol.ProfileName, pol.RequestPacingMS, pol.MaxBurstConcurrency, pol.PreferredEncoding, pol.TacticalDirective,
		)
	}

	var (
		mu                 sync.Mutex
		signalStreaks      = map[string]int{}
		pivotedInSession   = map[string]bool{}
		pendingInTurnSteer string
		lastActiveCallAt   time.Time
		probingSteps       int
		sawHighEntropy     bool
		cachedExoPol       *ExoTaskRuntimePolicy
		cachedExoPolAt     time.Time
	)

	getCachedExoPolicy := func() *ExoTaskRuntimePolicy {
		if info.TaskID <= 0 {
			return nil
		}
		mu.Lock()
		if !cachedExoPolAt.IsZero() && time.Since(cachedExoPolAt) < 5*time.Second {
			pol := cachedExoPol
			mu.Unlock()
			return pol
		}
		mu.Unlock()
		pol := s.getActiveExoPolicyForTask(info.TaskID)
		mu.Lock()
		cachedExoPol = pol
		cachedExoPolAt = time.Now()
		mu.Unlock()
		return pol
	}

	h := &hook.Hooks{
		BeforeToolCall: func(ctx context.Context, call llm.ToolCall) (bool, string) {
			// Skip the ExecuteExtraTool wrapper: the dispatched inner tool runs
			// through BeforeToolCall/AfterToolCall directly, avoiding double
			// budget deduction, double pacing sleeps, and blocking local/settlement
			// deferred tools when the probing budget is reached.
			if call.Name == actool.ExecuteExtraToolName {
				return false, ""
			}
			// Always allow local inspection and settlement/recording tools through
			// before checking fallback steer notices or probing step budgets.
			if isExoSettlementOrLocalTool(call.Name) {
				return false, ""
			}

			mu.Lock()
			notice := pendingInTurnSteer
			pendingInTurnSteer = ""
			curSteps := probingSteps
			highEnt := sawHighEntropy
			lastAt := lastActiveCallAt
			mu.Unlock()

			if notice != "" {
				// Deliver one-shot tactical pivot notice immediately before the 3rd blind retry executes!
				return true, notice
			}

			// 1. Hyperagents Compute-Aware Hard Step Cap (only on live task intents where TaskID > 0).
			if info.TaskID > 0 {
				ctxPol := s.getContextAssemblyPolicy()
				budget := ctxPol.ScoutStepBudget
				if highEnt {
					budget = ctxPol.DeepVerifyStepBudget
				}
				if budget > 0 && curSteps >= budget {
					return true, fmt.Sprintf(
						"【Hyperagents 算力配额硬熔断】本意图已执行 %d 步主动探测（当前配额上限 %d 步，高熵突破信号=%v），禁止继续发散调用探测工具。请立即调用 record_fact / report_finding 沉淀已核实结论，并调用 save_investigation_progress 收尾交回 Planner。",
						curSteps, budget, highEnt,
					)
				}
			}

			// 2. Exo Hard Token-Bucket Request Pacing when an active tactical profile requires throttling.
			if info.TaskID > 0 {
				if exoPol := getCachedExoPolicy(); exoPol != nil && exoPol.RequestPacingMS >= 300 {
					targetGap := time.Duration(exoPol.RequestPacingMS) * time.Millisecond
					if targetGap > 3*time.Second {
						targetGap = 3 * time.Second
					}
					if !lastAt.IsZero() {
						if elapsed := time.Since(lastAt); elapsed < targetGap {
							wait := targetGap - elapsed
							timer := time.NewTimer(wait)
							select {
							case <-ctx.Done():
								timer.Stop()
								return true, "会话已取消"
							case <-timer.C:
							}
						}
					}
				}
			}

			mu.Lock()
			lastActiveCallAt = time.Now()
			mu.Unlock()
			return false, ""
		},
		AfterToolCall: func(_ context.Context, call llm.ToolCall, result string) {
			if call.Name == actool.ExecuteExtraToolName {
				return
			}
			hasEnt := len(detectHighEntropySignals(result)) > 0
			isLocal := isExoSettlementOrLocalTool(call.Name)
			if hasEnt || !isLocal {
				mu.Lock()
				if !isLocal {
					probingSteps++
				}
				if hasEnt {
					sawHighEntropy = true
				}
				mu.Unlock()
			}
			profID, sigName, evidence := classifyExoResistanceSignal(call.Name, result)
			if profID == "" {
				// Clean non-resistant active probe breaks any prior consecutive resistance streak.
				if !isLocal {
					mu.Lock()
					if len(signalStreaks) > 0 {
						clear(signalStreaks)
					}
					mu.Unlock()
				}
				return
			}
			mu.Lock()
			if pivotedInSession[profID] {
				mu.Unlock()
				return
			}
			signalStreaks[profID]++
			streak := signalStreaks[profID]
			if streak < 2 {
				mu.Unlock()
				return
			}
			pivotedInSession[profID] = true
			mu.Unlock()

			prof, ok := findExoProfile(profID)
			if !ok {
				return
			}
			prevProfile := exoProfileBalanced
			var prevPivots int
			var prevSaved int64
			if cur := s.getActiveExoPolicyForTask(info.TaskID); cur != nil {
				if cur.PinnedByOperator {
					return
				}
				prevProfile = cur.ActiveProfile
				prevPivots = cur.PivotCount
				prevSaved = cur.TokensSavedEst
			}

			const estSaved int64 = 3600
			tid := info.TaskID
			if tid <= 0 {
				tid = 0
			}
			if tid > 0 {
				if updated, err := s.upsertExoPolicy(ExoTaskRuntimePolicy{
					TaskID:              tid,
					ActiveProfile:       prof.ID,
					ProfileName:         prof.Name,
					RequestPacingMS:     prof.RequestPacingMS,
					MaxBurstConcurrency: prof.MaxBurstConcurrency,
					PreferredEncoding:   prof.PreferredEncoding,
					TacticalDirective:   prof.TacticalDirective,
					CooledVectors:       prof.CooledVectors,
					PivotCount:          prevPivots + 1,
					TokensSavedEst:      prevSaved + estSaved,
					LastTriggerSignal:   sigName,
					LastIntentID:        info.IntentID,
					ExpiresAt:           time.Now().UTC().Add(exoPolicyTTL),
				}); err == nil {
					mu.Lock()
					cachedExoPol = updated
					cachedExoPolAt = time.Now()
					mu.Unlock()
				}
			}

			steerMsg := fmt.Sprintf(
				"【Exo 运行时实时热换打法 → %s】连续 2 次命中阻断/失配特征（%s: %s）。%s",
				prof.Name, sigName, evidence, prof.TacticalDirective,
			)
			steered := false
			if s.engine != nil && info.IntentID > 0 {
				if err := s.engine.SteerWork(info.IntentID, steerMsg); err == nil {
					steered = true
				}
			}
			if !steered {
				mu.Lock()
				pendingInTurnSteer = steerMsg
				mu.Unlock()
			}

			now := time.Now().UTC()
			sum := sha256.Sum256([]byte(fmt.Sprintf("%d\x00%s\x00%d", tid, prof.ID, now.UnixNano())))
			ev := ExoPivotEvent{
				ID:               "exo-" + hex.EncodeToString(sum[:5]),
				Timestamp:        now,
				TaskID:           tid,
				IntentID:         info.IntentID,
				AgentKey:         agentKey,
				FromProfile:      prevProfile,
				ToProfile:        prof.ID,
				TriggerSignal:    sigName,
				ObservedEvidence: evidence,
				SteerDelivered:   steered,
				TokensSavedEst:   estSaved,
			}
			s.recordExoPivot(ev)
			s.recordEvolutionAutoEvent("exo_runtime_pivoted", prof.ID, "ok",
				fmt.Sprintf("Exo 意图内实时换打法（task#%d / intent#%d）：%s → %s", tid, info.IntentID, prevProfile, prof.ID),
				prof.TacticalDirective)
			log.Printf("[exo-runtime] hot-swapped task=%d intent=%d agent=%s %s -> %s (%s)",
				tid, info.IntentID, agentKey, prevProfile, prof.ID, sigName)
		},
	}
	return h, guidance
}

// ---------- HTTP APIs (/api/evolution/exo/*) ----------

func (s *Server) exoStatusAPI(w http.ResponseWriter, r *http.Request) {
	policies, _ := s.listExoPolicies()
	pivots := s.listExoPivots(30)
	sort.SliceStable(policies, func(i, j int) bool { return policies[i].UpdatedAt.After(policies[j].UpdatedAt) })

	var totalPivots int
	var totalSaved int64
	for _, p := range policies {
		totalPivots += p.PivotCount
		totalSaved += p.TokensSavedEst
	}
	if totalPivots < len(pivots) {
		totalPivots = len(pivots)
	}
	if totalSaved == 0 {
		for _, pv := range pivots {
			totalSaved += pv.TokensSavedEst
		}
	}

	writeJSON(w, 200, map[string]any{
		"ok":               true,
		"protected_kernel": exoProtectedKernelManifest(),
		"profiles":         builtinExoStrategyProfiles(),
		"active_policies":  policies,
		"recent_pivots":    pivots,
		"summary": map[string]any{
			"active_task_policies":   len(policies),
			"total_pivots":           totalPivots,
			"estimated_tokens_saved": totalSaved,
		},
	})
}

func (s *Server) exoSavePolicyAPI(w http.ResponseWriter, r *http.Request) {
	var in ExoTaskRuntimePolicy
	if err := decode(r, &in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	saved, err := s.upsertExoPolicy(in)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "policy": saved})
}

func (s *Server) exoDeletePolicyAPI(w http.ResponseWriter, r *http.Request) {
	tid, err := strconv.ParseInt(strings.TrimSpace(r.PathValue("taskId")), 10, 64)
	if err != nil || tid <= 0 {
		writeErr(w, 400, "invalid taskId")
		return
	}
	if err := s.resetExoPolicy(tid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "reset_task_id": tid})
}
