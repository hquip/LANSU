package server

import "fmt"

// plannerNoProgressLimit is the number of consecutive committed planning rounds
// with no new facts/findings after which the engine trips the circuit breaker and
// stops auto-spawning new intents. High enough to allow a few legitimate early
// recon rounds, low enough to stop a spinning/degenerate model quickly before it
// burns unbounded LLM calls.
const (
	plannerNoProgressLimit       = 8
	plannerBlindspotMisses       = 3
	plannerBrainstormMisses      = 6
	plannerFindingStallPivotStep = 12

	// Substantive-progress hard breaker: trips when consecutive planning rounds
	// produce zero new findings, zero finding promotions, and zero new attack
	// surface even if low-value routine facts keep ticking up.
	plannerSubstantiveStallSmall = 18
	plannerSubstantiveStallLimit = 24
	plannerSubstantiveStallLarge = 30

	// maxUnattendedSelfCorrections bounds how many consecutive full stall-recovery
	// cycles an unlimited-timeout (TimeoutSeconds == 0) task will perform before
	// finally pausing and alerting the operator. Resets to 0 on any real progress.
	maxUnattendedSelfCorrections = 3
)

// Effective-information-gain weights. The planner's progress metric is a weighted
// cumulative score, not a raw node count, so that piling up low-value or repeated
// facts no longer reads as progress while genuinely confirming a finding or widening
// the attack surface does. Only deduped-effective / confirmed items earn weight — the
// metric cannot be gamed by re-emitting the same fact to keep the breaker open.
const (
	weightDistinctFact     = 1  // one deduped, confirmed fact
	weightAttackSurface    = 2  // one registered asset (a widened attack surface)
	weightCandidateFinding = 3  // an unproven candidate finding
	weightEvidenceReady    = 8  // a finding with live evidence awaiting review
	weightConfirmedFinding = 12 // a confirmed real finding
)

// Adaptive no-progress limit: a pinpoint target should pivot / trip sooner (little
// left to explore), a broad-scope target deserves more patience before the breaker
// stops auto-spawning. Sized around the default so existing mid-size behavior is
// unchanged, and kept above plannerBrainstormMisses so both pre-trip pivots still fire.
const (
	plannerNoProgressLimitSmall = 7
	plannerNoProgressLimitLarge = 12
	smallAttackSurfaceMax       = 3  // ≤ this many assets → a pinpoint target
	largeAttackSurfaceMin       = 25 // ≥ this many assets → a broad-scope target
)

// adaptiveNoProgressLimit scales the circuit-breaker patience by attack-surface size.
func adaptiveNoProgressLimit(attackSurface int) int {
	switch {
	case attackSurface <= smallAttackSurfaceMax:
		return plannerNoProgressLimitSmall
	case attackSurface >= largeAttackSurfaceMin:
		return plannerNoProgressLimitLarge
	default:
		return plannerNoProgressLimit
	}
}

// progressSample is one round's weighted-progress reading: the db-side exploration
// components plus the current attack-surface (asset) count. surfaceKnown=false means
// the asset count could not be read: the breaker then keeps the default patience and
// carries the previous surface forward instead of treating it as zero.
type progressSample struct {
	distinctFacts     int
	attackSurface     int
	surfaceKnown      bool
	candidateFindings int
	evidenceReady     int
	confirmedFindings int
	highCritFindings  int
	newFindings       int   // live finding rows created since the previous sample's cursor
	findingCursor     int64 // max finding id at this sample
}

// noProgressLimit is the breaker patience for this sample's target size.
func (s progressSample) noProgressLimit() int {
	if !s.surfaceKnown {
		return plannerNoProgressLimit
	}
	return adaptiveNoProgressLimit(s.attackSurface)
}

// substantiveStallLimit scales the long-horizon zero-finding/zero-surface hard
// breaker by attack-surface size.
func (s progressSample) substantiveStallLimit() int {
	if !s.surfaceKnown {
		return plannerSubstantiveStallLimit
	}
	switch {
	case s.attackSurface <= smallAttackSurfaceMax:
		return plannerSubstantiveStallSmall
	case s.attackSurface >= largeAttackSurfaceMin:
		return plannerSubstantiveStallLarge
	default:
		return plannerSubstantiveStallLimit
	}
}

// substantiveGainOver reports substantive exploration progress that cannot be
// mimicked by appending routine observation facts: widened attack surface, a
// new live finding, or a finding promoted to evidence_ready/confirmed.
func (s progressSample) substantiveGainOver(prev progressSample) bool {
	return s.attackSurface > prev.attackSurface ||
		s.newFindings > 0 ||
		s.evidenceReady > prev.evidenceReady ||
		s.confirmedFindings > prev.confirmedFindings
}

// gainedOver reports effective information gain versus the previous sample: a new
// deduped fact or asset, a new live finding row since the previous sample, or a finding
// promoted into evidence_ready/confirmed. Dismissals, suppressions and demotions of old
// findings can neither mask that gain nor fake it. Re-emitted duplicates add nothing.
func (s progressSample) gainedOver(prev progressSample) bool {
	return s.distinctFacts > prev.distinctFacts ||
		s.attackSurface > prev.attackSurface ||
		s.newFindings > 0 ||
		s.evidenceReady > prev.evidenceReady ||
		s.confirmedFindings > prev.confirmedFindings
}

func (s progressSample) score() int {
	return s.distinctFacts*weightDistinctFact +
		s.attackSurface*weightAttackSurface +
		s.candidateFindings*weightCandidateFinding +
		s.evidenceReady*weightEvidenceReady +
		s.confirmedFindings*weightConfirmedFinding
}

// findingTotal counts live (non-dismissed, non-dead-end) findings for the finding-
// stall pivot reminder.
func (s progressSample) findingTotal() int {
	return s.candidateFindings + s.evidenceReady + s.confirmedFindings
}

// progressGuard tracks whether successive planning rounds make progress, measured
// by effective information gain (progressSample.gainedOver). It trips after `limit`
// consecutive rounds that add nothing. Not safe for concurrent use: each task's planner loop is a
// single goroutine (Resume replaces the guard instead of mutating it).
type progressGuard struct {
	last              int
	lastSample        progressSample
	misses            int
	substantiveMisses int
	selfCorrections   int
	lastFindings      int
	findingMisses     int
	stallReview       *stallReviewTracker
}

type progressGuardSnapshot struct {
	state       progressGuard
	stallReview *stallReviewTracker
}

func (g *progressGuard) snapshot() progressGuardSnapshot {
	snap := progressGuardSnapshot{state: *g}
	if g.stallReview != nil {
		cp := *g.stallReview
		snap.stallReview = &cp
	}
	return snap
}

func (g *progressGuard) restore(snap progressGuardSnapshot) {
	*g = snap.state
	if snap.stallReview != nil {
		cp := *snap.stallReview
		g.stallReview = &cp
	} else {
		g.stallReview = nil
	}
}

func (g *progressGuard) observeMetacognitiveStall(highCrit int) (stage, hint string) {
	if g.stallReview == nil {
		g.stallReview = newStallReviewTracker()
	}
	return g.stallReview.Observe(highCrit)
}

// observeFindings tracks consecutive planning rounds with zero new findings
// (even when facts keep growing, e.g. circular offline forensics on archived
// traffic) and emits a periodic non-tripping pivot reminder.
func (g *progressGuard) observeFindings(findings int) (stage, hint string) {
	grew := findings > g.lastFindings
	g.lastFindings = findings
	if grew {
		g.findingMisses = 0
		return "", ""
	}
	g.findingMisses++
	if g.findingMisses >= plannerFindingStallPivotStep && g.findingMisses%plannerFindingStallPivotStep == 0 {
		return "finding_stall", "【长期零新增漏洞提醒（连续 12 轮规划未产出新漏洞）】请立即换向深挖：① 核查外部主动发包通道/代理与登录态是否正常（避免反复拆解旧流量或对首页做浅层只读 GET）；② 调 research_get_overview、list_api_inventory 与 discover_assets 扩展尚未触达的产品线、冷门/边缘/内部/管理/签票/导出接口与只读查询 POST JSON 旁路，以及前端 JS Source Map 隐藏 API 与 Tier 0 业务不变量（越权/IDOR、认证接管、注入、SSRF、RCE、业务逻辑）；③ **严禁**以「0 漏洞/空集满足」或汇总清单文档调用 prove_goal 伪造目标达成提前收尾。"
	}
	return "", ""
}

// observe records one round's progress count and reports whether the breaker
// should trip now. Growth over the previous round resets the miss streak. The
// baseline always follows the latest count, so a drop (intent hard-delete removes
// its facts) rebases instead of leaving an unreachable high-water mark.
func (g *progressGuard) observe(progress, limit int) bool {
	grew := progress > g.last
	g.last = progress
	return g.step(grew, limit)
}

// observeSample is observe for a weighted sample: the streak resets on any effective
// gain, and the baseline follows the latest sample (drops rebase, as in observe).
func (g *progressGuard) observeSample(s progressSample, limit int) bool {
	if !s.surfaceKnown {
		s.attackSurface = g.lastSample.attackSurface
	}
	grew := s.gainedOver(g.lastSample)
	if s.substantiveGainOver(g.lastSample) {
		g.substantiveMisses = 0
	} else {
		g.substantiveMisses++
	}
	g.lastSample = s
	g.last = s.score()
	return g.step(grew, limit)
}

// substantiveStalled reports whether consecutive rounds have produced neither
// new/promoted findings nor new attack surface past the adaptive hard cap,
// catching fact-only spinning that resets the short no-progress streak.
func (g *progressGuard) substantiveStalled(s progressSample) (bool, int) {
	if g == nil {
		return false, 0
	}
	limit := s.substantiveStallLimit()
	return g.substantiveMisses >= limit, limit
}

func (g *progressGuard) step(grew bool, limit int) bool {
	if grew {
		g.misses = 0
		g.selfCorrections = 0
		return false
	}
	g.misses++
	return g.misses >= limit
}

// trySelfCorrect resets a stalled unattended (unlimited-timeout) task up to
// maxUnattendedSelfCorrections consecutive times with an escalating strategic
// pivot directive instead of pausing immediately. Returns ok=false once all
// self-correction cycles have been exhausted with zero progress.
func (g *progressGuard) trySelfCorrect(limit int) (int, string, bool) {
	if g == nil || g.selfCorrections >= maxUnattendedSelfCorrections {
		return 0, "", false
	}
	g.selfCorrections++
	g.misses = 0
	g.substantiveMisses = 0
	hint := fmt.Sprintf(
		"【无人值守自动矫正 · 第 %d/%d 轮硬换向（连续 %d 轮无新增事实/资产/漏洞）】Token 充足，系统已自动阻止熔断暂停并重置停滞计数。你必须彻底放弃当前停滞路径，立即按以下顺序破局：① 调 discover_assets(mode=\"vendor_src\" 或 \"subdomains\") 或资产测绘工具开辟**尚未触达的新产品线、冷门子域、边缘/内部/管理/签票入口**并落库；② 若当前目标未授权面已基本打完、识别到高价值登录后业务功能但 auth_list_identities 为空，立即调用 notify_operator(kind=\"need_account\") 向操作员推送要账号/Cookie 提醒（写明目标 URL、功能与所需角色），发送后不要原地干等，继续推进其它未测未登录面；③ 切换到完全不同的攻击机理（前端 JS Source Map 隐藏接口与源码 sink、组件/框架级漏洞、认证/OAuth 链、SSRF、注入、业务逻辑），严禁重复旧失败方向或以 0 漏洞伪造 prove_goal。",
		g.selfCorrections, maxUnattendedSelfCorrections, limit,
	)
	return g.selfCorrections, hint, true
}

// pivotHint returns a structured perspective-switch prompt when planning stalls
// before tripping the hard circuit breaker:
//   - misses == 3: blindspot audit (untested surfaces, unverified assumptions, memory lookup)
//   - misses == 6: divergent brainstorm (2-3 fundamentally different attack vectors)
func (g *progressGuard) pivotHint() (stage, hint string) {
	switch g.misses {
	case plannerBlindspotMisses:
		return "blindspot", "【停滞预警 · 盲区自查（连续 3 轮无新事实/发现）】暂停沿同一路径或同一参数微调重试。请立即按三点排查盲区：① 查 research_get_overview 与 list_api_inventory，确认哪些 Tier 0 业务功能、只读查询 POST JSON 或对象 ID 归属从未实测；② 检查此前隐含假设是否未经对照验证（跨身份/跨租户边界、状态机跳步/逆序、Mass Assignment、网关路径规范化、写后独立读回）；③ 检索 query_memory / kb_search 获取同类业务或阻断现象的验证经验，跳过反思板中已证伪的 dead_end 后派发切视角新意图。"
	case plannerBrainstormMisses:
		return "brainstorm", "【停滞预警 · 发散破局（连续 6 轮无新进展，接近熔断）】请跳出当前主链路局部思路，按正交旁路提出 2–3 条本质不同的替代方向（如用 discover_assets 切入尚未触达的新产品线/冷门子域、深度解析前端 JS 隐藏接口与 API 契约、多身份 POST/GET 差分矩阵 auth_diff_readonly、批量/导出/回调/旧版本等旁路入口、一次性配额/并发幂等性）；仅对高价值攻击面派发新意图，严禁以 0 漏洞伪造 prove_goal 收尾。"
	default:
		return "", ""
	}
}
