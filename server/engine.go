package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"lansu/agent"
	"lansu/db"
	"lansu/intercept"
	"lansu/llmpool"
	"lansu/llmrec"
	"xbai/dispatch"
	"xbai/harness"
	"xbai/llm"
	session "xbai/session"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503,父exploration不存在)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error（provider/API 故障：LLM 层瞬时重试耗尽，或流已开始后中途断流）
// 收场的 work 不是「试过没做完」也不是真失败，而是外部抖动。默认把它当永久
// blocked 会白丢一条意图，所以这里对该终态额外重跑几次，每次之间退避一下，给
// provider 恢复的时间；重试期间若被暂停/终止/取消则立即让位给对应分支处理。
const (
	modelErrorRetries      = 2               // model_error 收场后额外重试的次数
	modelErrorRetryBackoff = 3 * time.Second // 每次重试前的退避
	maxIntentInfraRequeues = 3               // 上游 LLM 异常自动退回 open 重排上限
	workControlWaitTimeout = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router
// and deterministic preflight context-budget rejections (which would fail
// identically on every retry).
func mergeWriteCounts(a, b agent.WriteCounts) agent.WriteCounts {
	out := a
	out.Intelligence += b.Intelligence
	out.Loot += b.Loot
	out.Facts += b.Facts
	out.Assets += b.Assets
	out.Findings += b.Findings
	out.SourceSinks += b.SourceSinks
	out.Reflections += b.Reflections
	if b.InvestigationApplied {
		out.InvestigationApplied = true
		if b.Investigation != nil {
			out.Investigation = b.Investigation
		}
	}
	return out
}

func isLocalSandboxOrHostError(err error) bool {
	if err == nil {
		return false
	}
	low := strings.ToLower(err.Error())
	for _, m := range []string{
		"sandbox isolation probe failed",
		"sandbox dependency unavailable",
		"sandbox worker unavailable",
		"start persistent sandbox container",
		"unsupported sandbox backend",
	} {
		if strings.Contains(low, m) {
			return true
		}
	}
	return false
}

func retryableWorkerModelError(reason session.TerminalReason, err error) bool {
	return reason == session.ReasonModelError && !isLocalSandboxOrHostError(err) && !isTaskLLMRuntimeError(err) && !harness.IsContextBudgetError(err)
}

// workerAdaptiveEffortForIntent chooses the default adaptive effort hint for a
// worker intent when its LLM profile is configured as reasoning_effort="auto".
// Routine recon/discovery stays fast at "low"; complex exploitation, bypass,
// auth-diff, verification, and code-audit intents automatically step up to "medium".
func workerAdaptiveEffortForIntent(intent *db.Node) string {
	if intent == nil {
		return "low"
	}
	lower := strings.ToLower(string(intent.Payload))
	for _, kw := range []string{
		"exploit", "bypass", "rce", "ssrf", "idor", "sqli", "ssti", "deserial",
		"oauth", "jwt", "bfla", "bola", "chain", "audit", "retest", "verify",
		"越权", "绕过", "利用链", "反序列化", "注入", "代码审计", "复测", "破局", "提权",
	} {
		if strings.Contains(lower, kw) {
			return "medium"
		}
	}
	return "low"
}

// isUpstreamLLMInfraError distinguishes upstream LLM provider / gateway / stream
// failures from target-application errors or security blockers, so provider blips
// do not permanently block intents or poison Reflexion/LATS with false WAF tags.
// intentInfraRequeueable reports whether a failed intent may go back to open
// for another attempt. A context-budget rejection is deterministic for an
// unchanged configuration, so it is never requeued.
func intentInfraRequeueable(reason session.TerminalReason, err error) bool {
	return err != nil && !harness.IsContextBudgetError(err) && !isTaskLLMChainExhausted(err) && isUpstreamLLMInfraError(reason, err)
}

// intentLLMBlockedReason names the LLM-side cause of a blocked intent, which
// decides the event that may reopen it; "" means an ordinary blocked intent.
func intentLLMBlockedReason(reason session.TerminalReason, err error) string {
	switch {
	case err != nil && harness.IsContextBudgetError(err):
		return db.IntentBlockedContextBudget
	case isTaskLLMChainExhausted(err):
		return db.IntentBlockedLLMQuota
	case isUpstreamLLMInfraError(reason, err):
		return db.IntentBlockedLLMInfra
	}
	return ""
}

func isUpstreamLLMInfraError(reason session.TerminalReason, err error) bool {
	if isLocalSandboxOrHostError(err) {
		return false
	}
	if reason == session.ReasonModelError {
		return true
	}
	if err == nil {
		return false
	}
	if errors.Is(err, llm.ErrIncompleteModelOutput) || errors.Is(err, llmpool.ErrExhausted) || isTaskLLMRuntimeError(err) {
		return true
	}
	var httpErr *llm.HTTPFailure
	if errors.As(err, &httpErr) {
		return true
	}
	s := strings.ToLower(strings.TrimSpace(err.Error()))
	for _, marker := range []string{
		"model http ",
		"document model http ",
		"incomplete model output",
		"stream_eof",
		"llm 轮询",
		"llm profile #",
		"llm profile chain exhausted",
		"no available fallback llm provider",
		"model_not_found",
		"is not supported",
		"overloaded_error",
		"service temporarily unavailable",
		"rate_limit_error",
		"insufficient_quota",
		"quota_exceeded",
		"invalid_api_key",
		"anthropic: status ",
		"openai: status ",
	} {
		if strings.Contains(s, marker) {
			return true
		}
	}
	return false
}

func (e *Engine) bumpIntentInfraFailure(intentID int64) int {
	if e == nil || intentID <= 0 {
		return 0
	}
	v, _ := e.infraFails.LoadOrStore(intentID, new(int64))
	return int(atomic.AddInt64(v.(*int64), 1))
}

func (e *Engine) clearIntentInfraFailure(intentID int64) {
	if e == nil || intentID <= 0 {
		return
	}
	e.infraFails.Delete(intentID)
}

// LLMOutageActive reports whether the upstream LLM outage circuit breaker is open.
func (e *Engine) LLMOutageActive() bool {
	if e == nil {
		return false
	}
	return e.outage.Active()
}

// ResetLLMOutage clears the upstream LLM outage circuit (called when LLM config changes).
func (e *Engine) ResetLLMOutage() {
	if e == nil {
		return
	}
	e.outage.Reset()
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	stopped         atomic.Bool
	m               *Manager
	debounce        time.Duration
	plannerCooldown time.Duration
	outage          llmOutageGuard

	bc *Broadcaster // live activity pub/sub (SSE)

	// onTaskInactive fires when a task pauses, completes, or stops so host-owned
	// task resources (e.g. reverse crypto proxies) are torn down automatically.
	onTaskInactive func(taskID string)

	started      sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct      sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls     sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	plannerCalls sync.Map // taskID -> *int64, active planner.Plan executions
	workerCalls  sync.Map // taskID -> *int64, active worker.Execute executions
	paused       sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt  sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu sync.Mutex
	runtimes  map[string]*taskRuntime

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]workNotice

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	progressGuards sync.Map // taskID -> *progressGuard, no-progress circuit breaker
	infraFails     sync.Map // intentID -> *int64, consecutive upstream LLM infra failures
	cooldownUntil  sync.Map // taskID -> time.Time, active unattended cooldown deadline
	swarmSlotMu    sync.Mutex
	swarmReserved  map[string]int // taskID -> atomically reserved worker slots against SwarmQuotaFor

	// 任务级超时(见 docs/任务级超时与收尾设计.md):
	settling     sync.Map // taskID -> bool, 任务已进入收尾时序(停止派/领新意图)
	deadline     sync.Map // taskID -> int64 unix, 绝对截止时刻(首次运行时盖章;0/缺省=不限)
	stamped      sync.Map // taskID -> bool, first_run_at 是否已盖章(本进程内只盖一次)
	inflight     sync.Map // taskID -> *int64, 在跑的 planner.Plan + worker.Execute 计数(用于 drain)
	coordStarted sync.Map // taskID -> bool, deadline 协调器是否已启动(Run/reload 去重)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	workerResolve        func(t *Task, slot WorkerSlot) (*agent.Worker, error)
	slotState            sync.Map // task/slot -> slotAvailability
	slotPlans            sync.Map // task -> map[slot name]profile ID; immutable for a run
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness    func() bool
	proxyFailure func(taskID string, err error)
	// noProgressPause routes a circuit-breaker trip through the server's
	// coordinated pause (persisted reason, lifecycle, run segment) so the task
	// can be resumed like any other pause.
	noProgressPause          func(taskID string)
	unattendedCooldownNotify func(taskID string, recovery int, cooldown time.Duration)
	intentSettled            func(taskID string, intentID int64, finalState string, wrote agent.WriteCounts)
	timeoutAutoResume        func(t *Task) (resumed bool, queued bool, err error)
	onCouncilTrigger         func(taskID int64, triggerKind, reason string)
	onLLMOutageAlert         func(tripped bool, consecutive int, wait time.Duration, lastErr string)
	cooldownPending          sync.Map // taskID -> bool, deduplicates unattended cooldown timers
	swarmQuota               sync.Map // taskID -> int (effective dynamic worker quota; <=0 = unlimited/legacy)
	swarmExtraSlots          sync.Map // taskID -> int (number of dynamic overflow worker goroutines spawned)
}

func (e *Engine) SetProxyFailureHandler(fn func(string, error)) { e.proxyFailure = fn }

func (e *Engine) SetNoProgressPauseHandler(fn func(string)) { e.noProgressPause = fn }

func (e *Engine) SetUnattendedCooldownNotifyHandler(fn func(string, int, time.Duration)) {
	e.unattendedCooldownNotify = fn
}

func (e *Engine) SetIntentSettledHandler(fn func(string, int64, string, agent.WriteCounts)) {
	e.intentSettled = fn
}

func (e *Engine) SetTimeoutAutoResumeHandler(fn func(*Task) (bool, bool, error)) {
	e.timeoutAutoResume = fn
}

func (e *Engine) SetCouncilTriggerHandler(fn func(taskID int64, triggerKind, reason string)) {
	e.onCouncilTrigger = fn
}

func (e *Engine) SetLLMOutageAlertHandler(fn func(tripped bool, consecutive int, wait time.Duration, lastErr string)) {
	e.onLLMOutageAlert = fn
}

// tripNoProgress stops a task whose planner made no progress: installs the
// execution barrier immediately, then persists it as an orchestrator pause.
// coverageHoldsCompletion 判断覆盖型(∀)任务此刻是否「不得收尾」：覆盖率未达标且前沿未耗尽。
// 达成型任务、覆盖度关闭、无可量化覆盖面或已达标/前沿耗尽时返回 false（允许收尾）。
// 这是完备性地板，与 progressGuard 互补——progressGuard 仍是防无界自旋的最终熔断。纯读取。
func (e *Engine) coverageHoldsCompletion(t *Task) bool {
	if e.m == nil || e.m.assets == nil || t.Store == nil {
		return false
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return false
	}
	if !e.m.assets.CoverageEnabled(taskID) {
		return false
	}
	goal, desc := t.Store.CoverageIntentText()
	mode := db.ResolveExplorationMode(e.m.assets.ExplorationMode(taskID), goal, desc)
	if mode != db.ExplorationModeCover {
		return false
	}
	fr, ferr := e.m.assets.CoverageFrontier(context.Background(), taskID, t.Store.ID())
	if ferr != nil {
		return false
	}
	return db.CoverageHoldsCompletion(mode, fr, db.CoverageTargetFor(goal, desc))
}

func (e *Engine) tripNoProgress(t *Task, limit int) {
	e.tripNoProgressWithReason(t,
		fmt.Sprintf("连续 %d 轮规划无有效信息增益（去重事实/资产/漏洞均未增长），已自动熔断：停止继续派发新意图。补充目标或手动恢复后可继续。", limit),
		fmt.Sprintf("[planner] task %s 连续 %d 轮无进展，触发熔断：停止自动派发新意图", t.ID, limit))
}

func (e *Engine) tripSubstantiveNoProgress(t *Task, limit int) {
	e.tripNoProgressWithReason(t,
		fmt.Sprintf("连续 %d 轮规划无新增漏洞、无漏洞升级且无新增攻击面（仅累积常规观察事实），已自动熔断防空转：停止继续派发新意图。补充目标/凭据或手动恢复后可继续。", limit),
		fmt.Sprintf("[planner] task %s 连续 %d 轮无实质性漏洞/攻击面推进（仅刷常规事实），触发防空转硬熔断", t.ID, limit))
}

func (e *Engine) tripNoProgressWithReason(t *Task, summary, logMsg string) {
	log.Print(logMsg)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	e.paused.Store(t.ID, true)
	e.cancelExec(t.ID, agent.AbortPausedByOrchestrator)
	if e.noProgressPause != nil {
		// async: the coordinated pause takes task-control locks and must not run
		// inside this planner operation.
		go e.noProgressPause(t.ID)
	}
}

type slotAvailability struct {
	available bool
	lastEmit  time.Time
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelCauseFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel context.CancelCauseFunc
	done   chan error
	action string // user action: pause | cancel
}

// Analysis completion is an informational notice, distinct from planner/user
// corrections. Collecting that exact result consumes only its own notice.
type workNotice struct {
	message    string
	analysisID int64
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) progressGuardFor(taskID string) *progressGuard {
	v, _ := e.progressGuards.LoadOrStore(taskID, &progressGuard{blocked: &blockedIntentTracker{}})
	g, _ := v.(*progressGuard)
	return g
}

// progressSampleFor reads one round's weighted-progress sample for the task. ok=false
// means a DB read failed and the sample is UNKNOWN: callers must NOT move the breaker
// baseline or count a no-progress round on it. An asset-count failure alone does not
// poison the sample — surfaceKnown stays false (default breaker patience).
func (e *Engine) progressSampleFor(t *Task, taskID, sinceFindingID int64) (progressSample, bool) {
	ep, err := t.Store.ProgressMetrics(sinceFindingID)
	if err != nil {
		log.Printf("[planner] task %s 进展度量读取失败: %v", t.ID, err)
		return progressSample{}, false
	}
	sample := progressSample{
		distinctFacts:     ep.DistinctFacts,
		candidateFindings: ep.CandidateFindings,
		evidenceReady:     ep.EvidenceReadyFindings,
		confirmedFindings: ep.ConfirmedFindings,
		highCritFindings:  ep.HighCritFindings,
		newFindings:       ep.NewLiveFindings,
		findingCursor:     ep.MaxFindingID,
	}
	if e.m != nil && e.m.assets != nil {
		if counts, aerr := e.m.assets.CountsByTypeForTask(taskID); aerr == nil {
			for _, c := range counts {
				sample.attackSurface += c
			}
			sample.surfaceKnown = true
		} else {
			log.Printf("[planner] task %s 攻击面规模读取失败，自适应阈值回退默认耐心: %v", t.ID, aerr)
		}
	}
	return sample, true
}

func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
// SetOnTaskInactive registers a teardown callback fired when a task pauses,
// finishes, or stops.
func (e *Engine) SetOnTaskInactive(fn func(taskID string)) {
	e.onTaskInactive = fn
}

func (e *Engine) notifyTaskInactive(taskID string) {
	if id, err := strconv.ParseInt(taskID, 10, 64); err == nil && id > 0 {
		agent.InvalidateTaskProbeCache(id)
	}
	if e != nil && e.onTaskInactive != nil && taskID != "" {
		e.onTaskInactive(taskID)
	}
}

func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
	e.notifyTaskInactive(taskID)
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancelCause(parent)
		// LANSU owns business scheduling; the embedded kernel shares admission
		// across every planner/worker session belonging to this task. Lifetime
		// wake-ups must not consume the finite agent-tree budget permanently.
		limitCap := count
		if limitCap < db.MaxTaskWorkerCount+1 {
			limitCap = db.MaxTaskWorkerCount + 1
		}
		limits := dispatch.Limits{Agents: limitCap, Models: limitCap, PerEndpoint: limitCap, MaxNodes: 4096, Continuous: true}
		if cfg, err := session.RuntimeConfiguration(ctx); err == nil && cfg != nil {
			limits = cfg.Limits()
		}
		ctx = dispatch.WithRuntime(ctx, dispatch.New(limits, ""))
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	e.stopTaskWithCause(taskID, agent.AbortTaskDeleted)
}

func (e *Engine) stopTaskWithCause(taskID string, cause error) {
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, cause)
	e.notifyTaskInactive(taskID)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel(cause)
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.plannerCalls.Delete(taskID)
	e.workerCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.progressGuards.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.swarmQuota.Delete(taskID)
	e.swarmExtraSlots.Delete(taskID)
	e.slotPlans.Delete(taskID)
	e.slotState.Range(func(key, _ any) bool {
		keyText, ok := key.(string)
		if ok && strings.HasPrefix(keyText, taskID+"/") {
			e.slotState.Delete(key)
		}
		return true
	})
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.stopped.Load() || e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	// an explicit recovery starts a fresh no-progress streak; otherwise the
	// breaker would re-trip on the very next round at an unchanged graph.
	e.progressGuards.Delete(t.ID)
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	parent = llmrec.WithTaskID(parent, taskID)
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func decrementNonNegative(p *int64) {
	for {
		cur := atomic.LoadInt64(p)
		if cur <= 0 {
			return
		}
		if atomic.CompareAndSwapInt64(p, cur, cur-1) {
			return
		}
	}
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		decrementNonNegative(v.(*int64))
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

// BeginPlannerCall / EndPlannerCall track active planner.Plan executions so
// controllers (e.g. wait_agent_updates) can distinguish an active long-thinking
// planner round from an idle/stalled task.
func (e *Engine) BeginPlannerCall(taskID string) {
	v, _ := e.plannerCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndPlannerCall(taskID string) {
	if v, ok := e.plannerCalls.Load(taskID); ok {
		decrementNonNegative(v.(*int64))
	}
}

func (e *Engine) PlannerRunning(taskID string) bool {
	if e == nil {
		return false
	}
	if v, ok := e.plannerCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64)) > 0
	}
	return false
}

// BeginWorkerCall / EndWorkerCall track active worker executions per taskID.
func (e *Engine) tryReserveSwarmSlot(taskID string) bool {
	quota := e.SwarmQuotaFor(taskID)
	if quota <= 0 {
		return true
	}
	e.swarmSlotMu.Lock()
	defer e.swarmSlotMu.Unlock()
	if e.swarmReserved == nil {
		e.swarmReserved = map[string]int{}
	}
	active := e.swarmReserved[taskID]
	if running := e.RunningWorkers(taskID); running > active {
		active = running
	}
	if active >= quota {
		return false
	}
	e.swarmReserved[taskID]++
	return true
}

func (e *Engine) releaseSwarmSlot(taskID string) {
	e.swarmSlotMu.Lock()
	if e.swarmReserved != nil && e.swarmReserved[taskID] > 0 {
		e.swarmReserved[taskID]--
		if e.swarmReserved[taskID] == 0 {
			delete(e.swarmReserved, taskID)
		}
	}
	e.swarmSlotMu.Unlock()
}

func (e *Engine) inUnattendedCooldown(taskID string) bool {
	if v, ok := e.cooldownUntil.Load(taskID); ok {
		if until, ok := v.(time.Time); ok && time.Now().Before(until) {
			return true
		}
		e.cooldownUntil.Delete(taskID)
	}
	return false
}

func (e *Engine) BeginWorkerCall(taskID string) {
	v, _ := e.workerCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndWorkerCall(taskID string) {
	if v, ok := e.workerCalls.Load(taskID); ok {
		decrementNonNegative(v.(*int64))
	}
}

func (e *Engine) RunningWorkers(taskID string) int {
	if e == nil {
		return 0
	}
	if v, ok := e.workerCalls.Load(taskID); ok {
		if n := atomic.LoadInt64(v.(*int64)); n > 0 {
			return int(n)
		}
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

func NewEngine(m *Manager) *Engine {
	return &Engine{m: m, debounce: 800 * time.Millisecond, plannerCooldown: 20 * time.Second, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]workNotice{},
		runtimes: map[string]*taskRuntime{}}
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	if run != nil && e.m != nil && e.m.pg != nil {
		ctx, done := context.WithTimeout(context.Background(), 2*time.Second)
		if err := e.m.pg.CloseTaskFeedback(ctx, intentID); err != nil {
			log.Printf("[feedback] failed to close receipt for intent %d", intentID)
		}
		done()
	}
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 当前没有运行中的 work（可能已结束或未被领取）", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 意图 %d 正在执行 %s 操作", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("等待意图 %d %s 收尾: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	changed, err := store.CompareAndSetIntentState(intentID, expected, state)
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图 %d 不再是 %s 状态", db.ErrIntentStateConflict, intentID, expected)
	}
	return nil
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("纠偏消息不能为空")
	}
	// Hold workMu while locking steerMu (same order as queueAnalysisNotice) so
	// detachWork cannot remove work[intentID] and leave a leaked steerBox entry.
	e.workMu.Lock()
	if e.work[intentID] == nil {
		e.workMu.Unlock()
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], workNotice{message: msg})
	e.steerMu.Unlock()
	e.workMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	return e.drainSteerForTool(intentID, "")
}

func (e *Engine) drainSteerForTool(intentID int64, toolName string) (string, bool) {
	if e.m != nil && e.m.pg != nil {
		ctx, done := context.WithTimeout(context.Background(), 2*time.Second)
		receipt, err := e.m.pg.DeliverTaskFeedback(ctx, intentID)
		done()
		if err == nil {
			return fmt.Sprintf("反馈回执 #%d：%s\n先调用 ack_agent_task_feedback(feedback_id=%d,outcome=accepted/blocked/not_applicable,note=具体接收意见)，再继续工具动作。确认接收不代表已执行或验收通过。", receipt.ID, receipt.Message, receipt.ID), true
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return "反馈回执暂时不可读取，请等待平台恢复，不得声称反馈已处理。", true
		}
	}
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	// Corrections always take priority, including when the next call collects
	// analysis. Only passive completion notices wait for that successful read.
	selected := -1
	for i, notice := range q {
		if notice.analysisID == 0 {
			selected = i
			break
		}
	}
	if selected < 0 {
		if toolName == "get_task_analysis_result" || toolName == "get_task_analysis_results" {
			return "", false
		}
		selected = 0
	}
	notice := q[selected]
	q = append(q[:selected], q[selected+1:]...)
	if len(q) == 0 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q
	}
	return notice.message, true
}

func (e *Engine) queueAnalysisNotice(intentID, jobID int64, message string) error {
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("analysis requester is no longer running")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	var pending bool
	if err := e.m.pg.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM agent_delegations d WHERE d.id=$1 AND ((d.requested_by_intent_id=$2 AND NOT d.executor_collected) OR EXISTS(SELECT 1 FROM analysis_recipients a WHERE a.delegation_id=d.id AND a.intent_id=$2 AND NOT a.collected)))`, jobID, intentID).Scan(&pending); err != nil {
		return err
	}
	if !pending {
		return nil
	}
	e.workMu.Lock()
	defer e.workMu.Unlock()
	if e.work[intentID] == nil {
		return fmt.Errorf("analysis requester is no longer running")
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], workNotice{message: message, analysisID: jobID})
	e.steerMu.Unlock()
	return nil
}

func (e *Engine) clearAnalysisNotice(intentID, jobID int64) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	kept := q[:0]
	for _, notice := range q {
		if notice.analysisID != jobID {
			kept = append(kept, notice)
		}
	}
	if len(kept) == 0 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = kept
	}
}

func (e *Engine) queueTaskFeedback(ctx context.Context, taskID, intentID, controller int64, key, message string) (db.TaskFeedback, error) {
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return db.TaskFeedback{}, fmt.Errorf("执行意图当前没有运行，反馈未排队；不会恢复任务")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 5*time.Second)
		defer cancel()
	}
	return e.m.pg.QueueTaskFeedback(ctx, taskID, intentID, controller, key, message)
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// 它同时负责「空转回合」的续跑，见 Stop。
type steerHooks struct {
	drainForTool  func(string) (string, bool)
	analysisCheck func() (string, error)
	inner         session.HookRunner
	drain         func() (string, bool)
	// nudges 是本条意图已注入的空转续跑次数，上限 limit。指针:harness 持有的是
	// steerHooks 的值拷贝，计数必须共享同一份。
	nudges *atomic.Int64
	// limit 是空转续跑的次数上限，由 Engine.emptyTurnNudgeLimit() 从「空响应重试
	// 次数」解析而来。<=0 = 不介入(用户显式关掉了这层)。
	limit int
	// label 形如 "worker-1 · #42"，只用于日志。
	label string
}

// 空转回合(只有思考、既无正文也无工具调用)续跑次数的默认值，与 SDK 空响应重试的
// 内置默认(xbai/llm/openai.go 的 emptyResponseRetries)保持一致——两层共用同一个
// 旋钮，不配置时的行为也该对齐。解析见 Engine.emptyTurnNudgeLimit。
//
// 注意这个数是「一条意图的总量」，不是「连续几次」：内核 harness 另有连续无工具
// Stop 续跑硬上限（MaxConsecutiveStopContinues=3）兜底，这里再按整条意图总量闸住
// 「工具 → 空转 → 推 → 工具 → 空转」这种病态循环，别让它把意图预算耗光。
const defaultEmptyTurnNudges = 2

// emptyTurnNudge 是空转回合注入的续跑指令。
//
// 这种回合在 harness 眼里是一次自然结束(stop_reason=end_turn 且无 tool_use)，五层
// LLM 重试一层都不适用——它不是错误，是模型「想完了但没动手」。SDK 的空响应重试也
// 够不着:它以「有没有 yield 过事件」判空，而思考增量本身就是事件(xbai/llm/openai.go
// 的 SEThinkingDelta)，所以 thinking-only 不算空。何况那层是原样重发整个 prompt，
// 对这种由上下文形状决定的空转，重发只会让模型再想一遍。这里换成追加一条指令，让它
// 带着已经产出的思考继续，输入变了才有理由给出不同的行为。
const emptyTurnNudge = "【空转提醒】你上一轮只输出了思考过程，既没有给出正文回复，也没有调用任何工具，" +
	"这一轮等于没有产出。请直接执行你刚才想好的下一步：要么调用工具，要么给出结论文字。不要重复思考。"

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.ChatMessage) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if !session.InChildSubagent(ctx) {
		if msg, ok := func() (string, bool) {
			if name == "ack_agent_task_feedback" {
				return "", false
			}
			if h.drainForTool != nil {
				return h.drainForTool(name)
			}
			if h.drain == nil {
				return "", false
			}
			return h.drain()
		}(); ok {
			return true, "【规划者实时纠偏】" + msg +
				"\n（这是规划者对本意图的即时指令；本次工具调用未执行，请据此调整下一步。若与你当前打算冲突，以此为准。）", nil
		}
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop 在 guard 原有语义之上补一层「空转回合」续跑:模型只输出了思考、既没给正文
// 也没调工具时，harness 会把它当成自然结束并以空 summary 收场(query.go 的
// ReasonCompleted + asst.Text())，一条本来还没做完的意图就这样断在半路。此时注入
// 一条续跑指令，让模型带着已有思考接着走。
func (h steerHooks) Stop(ctx context.Context, messages []llm.ChatMessage) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	if session.InChildSubagent(ctx) {
		return prevent, blocking, msg
	}
	if !prevent && len(blocking) == 0 && h.drain != nil {
		if feedback, ok := h.drain(); ok {
			return false, []string{"【结束前处理总控反馈】" + feedback}, ""
		}
	}
	if !prevent && len(blocking) == 0 && h.analysisCheck != nil && ctx.Err() == nil {
		pending, err := h.analysisCheck()
		if err != nil {
			return false, []string{"分析请求状态暂不可读，请核对后再结束，不得声称分析已完成。"}, ""
		}
		if pending != "" {
			return false, []string{pending}, ""
		}
	}
	// inner 已经决定硬停、或已经要注入自己的续跑消息 → 尊重它，不再叠加。
	// limit<=0 = 用户把「空响应重试次数」配成了 -1，即显式关掉这层。
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] 空转回合(仅思考、无正文无工具)已达续跑上限 %d，放行收场", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] 空转回合(仅思考、无正文无工具)，注入续跑指令 (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// HandlesEmptyTurnNudge reports that steerHooks owns empty/thinking-only turn
// nudging for this worker run (using Engine.emptyTurnNudgeLimit across replays),
// preventing the session runner from stacking a second recovery budget.
func (h steerHooks) HandlesEmptyTurnNudge() bool { return h.nudges != nil }

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("意图 %d 当前没有运行中的 work（可能已结束或未被领取）", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

const (
	activityWriteTimeout         = 8 * time.Second
	progressActivityWriteTimeout = 3 * time.Second
	activityDiagTimeout          = 1 * time.Second
)

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	return e.emitActivityContext(context.Background(), t, r)
}

// emitActivityContext persists one captured step with a bounded SQL context so
// database stalls cannot hang model requests or task lifecycles indefinitely.
// Ephemeral streaming "思考中（..." progress ticks are pushed over live SSE only
// (never persisted to PostgreSQL), because flush() writes the single durable
// Kind="thinking" row once reasoning finishes; this prevents multi-GB DB bloat
// and write timeouts under concurrent workers.
func (e *Engine) emitActivityContext(ctx context.Context, t *Task, r db.Activity) db.Activity {
	if r.Kind == "progress" && strings.HasPrefix(r.Summary, "思考中（") {
		if r.CreatedAt.IsZero() {
			r.CreatedAt = time.Now()
		}
		e.bc.Publish(t.ID, r)
		e.touch(t.ID)
		return r
	}
	id, err := e.appendActivityContext(ctx, t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "执行中" forever, and
		// a lost 'result'/'round' record leaves the session with no summary ("无总结").
		// Everything needed to分析根因 goes into ONE error-level line: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			diagCtx, cancelDiag := context.WithTimeout(context.Background(), activityDiagTimeout)
			exists, refs, maxID, dErr := e.m.pg.ExplorationDiagContext(diagCtx, storeID)
			cancelDiag()
			if dErr != nil {
				diag = fmt.Sprintf(" | FK诊断查询失败(store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK诊断: store.expID=%d task.ExpID=%d exploration存在=%v 引用它的task数=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s 丢弃活动记录(该任务累计第 %d 条) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivityContext persists one activity row with a bounded context deadline.
// Transient "progress" rows make a single cancellable attempt so they never
// retry against a stalled DB; durable rows share activityWriteTimeout across up
// to 3 attempts using context.WithoutCancel so cancellation terminal rows still flush.
func (e *Engine) appendActivityContext(ctx context.Context, t *Task, r db.Activity) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	maxAttempts := 3
	baseCtx := context.WithoutCancel(ctx)
	timeout := activityWriteTimeout
	if r.Kind == "progress" {
		maxAttempts = 1
		baseCtx = ctx
		timeout = progressActivityWriteTimeout
	}
	writeCtx, cancel := context.WithTimeout(baseCtx, timeout)
	defer cancel()

	var id int64
	var err error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if id, err = t.Store.AppendActivityContext(writeCtx, r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s 写入第 %d 次重试成功 (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s 写入失败 (第 %d/%d 次, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, maxAttempts, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		if attempt >= maxAttempts || writeCtx.Err() != nil {
			break
		}
		timer := time.NewTimer(time.Duration(attempt) * 25 * time.Millisecond)
		select {
		case <-writeCtx.Done():
			timer.Stop()
			return 0, err
		case <-timer.C:
		}
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

func (e *Engine) SetWorkerResolver(fn func(t *Task, slot WorkerSlot) (*agent.Worker, error)) {
	e.workerResolve = fn
}

func (e *Engine) reportSlotAvailability(t *Task, slot WorkerSlot, err error) {
	key := t.ID + "/" + slot.Name
	now := time.Now()
	value, loaded := e.slotState.LoadOrStore(key, slotAvailability{available: err == nil, lastEmit: now})
	state := value.(slotAvailability)
	if err == nil {
		if loaded && !state.available {
			e.slotState.Store(key, slotAvailability{available: true, lastEmit: now})
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: fmt.Sprintf("%s 绑定的 LLM 配置 #%d 已恢复，可以继续领取任务", slot.Name, slot.ProfileID)})
		}
		return
	}
	if loaded && state.available {
		state.available = false
		state.lastEmit = now
		e.slotState.Store(key, state)
	} else if loaded && now.Sub(state.lastEmit) < 5*time.Minute {
		return
	} else {
		state = slotAvailability{available: false, lastEmit: now}
		e.slotState.Store(key, state)
	}
	summary := fmt.Sprintf("%s 绑定的 LLM 配置 #%d 不可用（已删除或配置无效），该会话暂停领取任务，不会回退到默认模型", slot.Name, slot.ProfileID)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", IsError: true, Summary: summary, Detail: err.Error()})
	log.Printf("[worker %s] task %s pinned profile #%d unavailable: %v", slot.Name, t.ID, slot.ProfileID, err)
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	if e.stopped.Load() || ctx.Err() != nil {
		return
	}
	slots, err := workerSlotsForTask(t, e.m.WorkerPools(), e.m.Workers())
	if err != nil {
		log.Printf("[engine] task %s worker pool invalid, using legacy workers: %v", t.ID, err)
		slots, _ = ExpandWorkerSlots(nil, workerCountForTask(t, e.m.Workers()))
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	plan := make(map[string]int64, len(slots))
	for _, slot := range slots {
		plan[slot.Name] = slot.ProfileID
	}
	// Publish slotPlans BEFORE registerTaskRoutines exposes e.runtimes[t.ID],
	// preventing ApplySwarmQuota from observing baseSlots=0 and spawning duplicate slots.
	e.slotPlans.Store(t.ID, plan)
	rt := e.registerTaskRoutines(ctx, t.ID, 1+len(slots))
	e.deleteMu.RUnlock()
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	for _, slot := range slots {
		slot := slot
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, slot) })
	}
	e.startDeadlineCoordinator(ctx, t) // 任务级超时定时器(仅 timeout>0;去重)
	// 仅在「完全没有活动意图(open+running)」时才 kick 首轮规划。带种子意图的任务:种子已
	// 是 open,或已被上面刚起的 worker 抢先 claim 成 running——两种都算「有活干」,一律跳过
	// 首轮 planner,worker 直接领种子意图开跑,跑完由 NotifyDone/心跳唤醒 planner。
	// ⚠️ 不能用 Frontier(只数 open):worker 领取(open→running)与本检查存在竞态,会误 kick。
	// 重启自动恢复时也可能只剩 running 意图,同样应跳过。
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// workerSlotsForTask preserves an explicit task concurrency override. Tasks
// using the global default inherit its model pools and their pinned profiles.
func workerSlotsForTask(t *Task, pools []WorkerPool, global int) ([]WorkerSlot, error) {
	if t != nil && t.WorkerCount > 0 {
		return ExpandWorkerSlots(nil, workerCountForTask(t, global))
	}
	return ExpandWorkerSlots(pools, global)
}

func workerCountForTask(t *Task, global int) int {
	if t != nil && t.WorkerCount > 0 {
		// Direct database edits can bypass validation; cap those values so the
		// engine never starts more than the supported per-task worker count.
		if t.WorkerCount > db.MaxTaskWorkerCount {
			return db.MaxTaskWorkerCount
		}
		return t.WorkerCount
	}
	return global
}

// plannerHeartbeatInterval 解析任务的 planner 心跳间隔。db.CreateTask 已归一
// (低于 600 一律抬到 600);这里再兜一次底,防内存态异常值。
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // 下限=默认=600(10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// resetPlannerTimer 安全重臂一个可能已触发的 Timer(标准 Stop→drain→Reset 模式)。
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// 心跳定时器在 loop 入口臂 = 从任务 start 计时:即使是跳过首轮 planner 的 seed 任务
	// (Run 里 frontier 非空不 kick 首轮)、这里一直阻塞,心跳也会在「任务 start + interval」
	// 触发第一轮规划。之后每次唤醒(边沿/心跳)都重臂 = 距上次任意规划触发的时长。
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()
	var validationRecheck *time.Timer
	var validationRecheckC <-chan time.Time
	var offeredValidationRevision string
	disarmValidationRecheck := func() {
		offeredValidationRevision = ""
		validationRecheckC = nil
		if validationRecheck != nil {
			validationRecheck.Stop()
		}
	}
	defer func() {
		if validationRecheck != nil {
			validationRecheck.Stop()
		}
	}()

	// runRound 跑一轮规划(含 debounce 合并 + 各 guard)。src 仅用于日志区分触发来源。
	runRound := func(src string) {
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-ctx.Done():
				timer.Stop()
				return
			case <-t.notify:
				disarmValidationRecheck()
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			e.trySettleValidationGoals(ctx, t, "")
			return
		}
		if e.IsPaused(t.ID) {
			return // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		// 任务级超时收尾中:丢弃普通唤醒——worker 收尾写回、Resume 的 Notify 都不再
		// 触发常规规划轮;终局那一轮由协调器(settleTask)直接驱动,不走这里。
		if e.isSettling(t.ID) {
			return
		}
		e.cascadeUnsatisfiableIntents(t)
		if e.closeWorkflowExecutionIfReady(t) {
			return
		}
		// goalless（人工直投）分支：任务已无 open 目标时 planner 不跑——跑了会重判
		// met→cancelExec 杀掉用户经主 agent 直投的意图。是否结束改由 frontier 决定：
		// 还有 open/running 意图 → 保持 running、静默等待；意图已全部跑干 → 落 done。
		// 整段纯 Go、不触发任何 LLM 调用，也不打规划轮 marker。
		var pendingResearch db.ResearchPendingSummary
		leanModeOn := false
		if rtCfg, rerr := session.RuntimeConfiguration(ctx); rerr == nil && rtCfg != nil && rtCfg.LeanMode {
			leanModeOn = true
		}
		if !leanModeOn {
			var pendingErr error
			pendingResearch, pendingErr = t.Store.ResearchPendingSummary(ctx)
			if pendingErr != nil {
				log.Printf("[planner] task %s 未结清单读取失败，保留运行态: %v", t.ID, pendingErr)
				return
			}
		}
		if e.convergeAfterFindingValidationsIfReady(ctx, t, pendingResearch) {
			return
		}
		if offeredValidationRevision != "" && e.trySettleValidationGoals(ctx, t, offeredValidationRevision) {
			return
		}
		if open, err := t.Store.HasOpenGoal(); err == nil && !open && pendingResearch.Blocking == 0 {
			if e.coverageHoldsCompletion(t) {
				// 覆盖型(∀)任务：虽无 open 目标，但覆盖率未达标且前沿未耗尽 → 不收尾。
				// 还有在跑意图就静默等其产出；否则落入下方 planner 轮按未覆盖前沿补派意图。
				// progressGuard 仍是防无界自旋的最终熔断。
				if active, aerr := t.Store.HasActiveIntent(); aerr == nil && active {
					return
				}
				log.Printf("[goalless] task %s 覆盖型完备性未达标，暂不收尾，转入规划补测", t.ID)
			} else {
				if summary, ok := e.taskFindingValidationSummary(ctx, t); !ok || summary.PendingReviews > 0 {
					return
				}
				t.drainTriggers() // 丢弃累积的 done/finding 触发，避免 goalless 长会话里无界增长
				if active, err := t.Store.HasActiveIntent(); err == nil && !active {
					// frontier 抽干且无在跑意图 → 收尾。用 Guarded 版做 CAS，避免踩到并发的
					// pause/delete/超时收尾的状态转换。
					if won, err := e.m.SetTaskStatusGuardedReason(t.ID, "done", db.StopReasonFrontierEmpty); err != nil {
						log.Printf("[goalless] task %s 收尾落 done 失败: %v", t.ID, err)
					} else if won {
						e.notifyTaskInactive(t.ID)
						e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
							Summary: "目标已全部达成，直投意图已执行完毕，任务结束"})
					}
				}
				return // goalless 分支永不进入 planner.Plan
			}
		}
		if e.inUnattendedCooldown(t.ID) {
			return
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		if err := e.m.StartTaskRunSegment(t.ID); err != nil {
			log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
		}
		e.stampFirstRun(t) // 首次真正规划 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
		e.touch(t.ID)
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
		emit := func(r db.Activity) {
			if r.Kind == "tool_result" && r.IsError && e.proxyFailure != nil && isGlobalProxyDialFailure(errors.New(r.Detail+" "+r.Summary)) {
				e.proxyFailure(t.ID, errors.New(r.Detail+" "+r.Summary))
			}
			e.emitActivityContext(ectx, t, r)
		}
		if plan, ok := e.slotPlans.Load(t.ID); ok {
			ectx = agent.WithExecutionSlots(ectx, len(plan.(map[string]int64)))
		}
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		// no-progress circuit breaker: when consecutive committed planning rounds add
		// no new facts/findings, inject structured blindspot/brainstorm pivots before
		// finally stopping auto-spawning so a spinning model gets two chances to shift
		// perspective without burning unbounded LLM calls. Resets on any real progress.
		var pivotHint string
		var guard *progressGuard
		var guardBefore progressGuardSnapshot
		guardObserved := false
		if g := e.progressGuardFor(t.ID); g != nil {
			guard = g
			taskIDForMetrics, _ := strconv.ParseInt(t.ID, 10, 64)
			if sample, ok := e.progressSampleFor(t, taskIDForMetrics, g.lastSample.findingCursor); !ok {
				// UNKNOWN sample (DB read failed): do not move the baseline and do not
				// count a no-progress round, so a transient DB fault neither falsely trips
				// the breaker nor hides itself as silent zero-progress spinning.
				log.Printf("[planner] task %s 本轮进展度量为 unknown，跳过熔断判定(不更新基线、不计无进展轮次)", t.ID)
				e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
					Summary: "进展度量采样失败(数据库读取异常)，本轮不参与无进展/熔断判定并已记录，请检查数据库连通性。"})
			} else {
				guardBefore = g.snapshot()
				guardObserved = true
				unattended := t.TimeoutSeconds <= 0
				unattendedBroad := unattended && sample.surfaceKnown && sample.attackSurface >= 50
				limit := sample.noProgressLimit()
				if unattendedBroad {
					limit *= 2
				}
				councilReason := ""
				if g.observeSample(sample, limit) {
					if unattended {
						if cycle, corrHint, ok := g.trySelfCorrect(limit); ok {
							pivotHint = corrHint
							councilReason = fmt.Sprintf("任务连续 %d 轮规划零新增，触发第 %d/%d 次无人值守自动矫正", limit, cycle, maxUnattendedSelfCorrections)
							log.Printf("[planner] task %s 连续 %d 轮无新进展，触发无人值守自动矫正 (%d/%d)：注入硬换向提示继续运行",
								t.ID, limit, cycle, maxUnattendedSelfCorrections)
							e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
								Summary: fmt.Sprintf("连续 %d 轮无新进展，已触发第 %d/%d 次无人值守自动矫正（强制换向扩面/要账号提醒），任务不暂停继续运行。", limit, cycle, maxUnattendedSelfCorrections)})
						} else {
							recovery, allowMore := g.resetForCooldownRecovery()
							if !allowMore {
								log.Printf("[planner] task %s 无人值守任务已连续 %d 次冷静期自恢复仍零新增，自动熔断暂停防无限空烧", t.ID, maxUnattendedCooldownRecoveries)
								e.tripNoProgress(t, limit)
								return
							}
							e.cooldownUntil.Store(t.ID, time.Now().Add(unattendedCooldownDuration))
							log.Printf("[planner] task %s 无人值守任务完成 %d 轮自动矫正仍零新增，进入 %v 冷静期后自动恢复扩面（第 %d/%d 次自恢复）",
								t.ID, maxUnattendedSelfCorrections, unattendedCooldownDuration, recovery, maxUnattendedCooldownRecoveries)
							e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
								Summary: fmt.Sprintf("已完成 %d 轮自动矫正仍无新增进展：进入 %v 冷静期（第 %d/%d 次自恢复），期间忽略自动唤醒，到期后自动恢复扩面深挖。",
									maxUnattendedSelfCorrections, unattendedCooldownDuration, recovery, maxUnattendedCooldownRecoveries)})
							if e.unattendedCooldownNotify != nil {
								go e.unattendedCooldownNotify(t.ID, recovery, unattendedCooldownDuration)
							}
							if e.onCouncilTrigger != nil {
								if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
									e.onCouncilTrigger(tid, "stall", fmt.Sprintf("无人值守任务连续 %d 轮自动矫正仍零新增，请多模型合议给出全新破局方案", maxUnattendedSelfCorrections))
								}
							}
							if _, already := e.cooldownPending.LoadOrStore(t.ID, true); !already {
								coolCtx := e.execContextFor(ctx, t.ID)
								go func(task *Task, cctx context.Context) {
									defer e.cooldownPending.Delete(task.ID)
									defer e.cooldownUntil.Delete(task.ID)
									timer := time.NewTimer(unattendedCooldownDuration)
									defer timer.Stop()
									select {
									case <-cctx.Done():
										return
									case <-timer.C:
										e.cooldownUntil.Delete(task.ID)
										if e.IsPaused(task.ID) || e.IsDeleting(task.ID) || e.stopped.Load() {
											return
										}
										log.Printf("[planner] task %s 无人值守冷静期结束，自动唤醒新一轮规划扩面", task.ID)
										e.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
											Summary: "无人值守冷静期结束，已自动唤醒新一轮规划并切换新攻击面继续挖掘。"})
										task.Notify()
									}
								}(t, coolCtx)
							}
							return
						}
					} else {
						e.tripNoProgress(t, limit)
						return
					}
				}
				if pivotHint == "" {
					if stalled, hardLimit := g.substantiveStalled(sample); stalled {
						if unattendedBroad {
							// Unattended unlimited-timeout broad-scope SRC hunt: do not hard-pause
							// while workers are still producing distinct facts; reset the long-horizon
							// counter and inject a mandatory expand-surface / deep-pivot hint instead.
							g.substantiveMisses = 0
							pivotHint = fmt.Sprintf("【无人值守长跑换向提醒（连续 %d 轮未新增漏洞或攻击面）】当前为不限时大范围持续挖掘任务，禁止自动停机或以 0 漏洞伪造收尾。请立即：① 调用 discover_assets 扩展尚未触达的产品线或冷门子域；② 若未授权面已测尽且发现高价值登录后功能但尚无账号，调 notify_operator(kind=\"need_account\") 提醒操作员给账号并先切往其它未登录面；③ 委派 js_analyst / component_analyst 深挖高价值应用的 JS Bundle 与隐藏 API，切换到全新攻击机理继续深挖。", hardLimit)
							councilReason = fmt.Sprintf("任务连续 %d 轮未新增漏洞或新攻击面（干烧换向）", hardLimit)
							log.Printf("[planner] task %s 无人值守广域任务达到 %d 轮实质空窗，注入换向扩面提示并继续运行", t.ID, hardLimit)
							e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
								Summary: fmt.Sprintf("无人值守大范围任务连续 %d 轮无新增漏洞/攻击面，已自动注入换向扩面提示继续推进（不自动暂停）。", hardLimit)})
						} else {
							e.tripSubstantiveNoProgress(t, hardLimit)
							return
						}
					}
				}
				// Advance all three stall trackers unconditionally so findingMisses and
				// metacognitive stall active time never stall behind earlier else-if hits;
				// still inject only the highest-priority non-empty hint into this round.
				pivotStage, pHint := g.pivotHint()
				findingStage, fHint := g.observeFindings(sample.findingTotal())
				metaStage, mHint := g.observeMetacognitiveStall(sample.highCritFindings)
				if pivotHint == "" {
					if bCount, _, bHint, ok := g.consumeBlockedCorrection(); ok {
						pivotHint = bHint
						councilReason = fmt.Sprintf("连续 %d 条意图受阻(blocked)", bCount)
						log.Printf("[planner] task %s 连续 %d 条意图受阻(blocked)，触发快速自动矫正绕行", t.ID, bCount)
						e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
							Summary: fmt.Sprintf("连续 %d 条意图受阻（blocked），已触发快速自动矫正：自动绕开受阻路径、必要时推送求助并切换新攻击面。", bCount)})
					}
				}
				if pivotHint == "" {
					switch {
					case pHint != "":
						pivotHint = pHint
						councilReason = fmt.Sprintf("连续 %d 轮无新进展（%s）", g.misses, pivotStage)
						log.Printf("[planner] task %s 连续 %d 轮无新进展，注入 %s 破局提示", t.ID, g.misses, pivotStage)
						e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
							Summary: fmt.Sprintf("连续 %d 轮无新进展，已自动向 planner 注入 %s 破局提示。", g.misses, pivotStage)})
					case fHint != "":
						pivotHint = fHint
						councilReason = fmt.Sprintf("连续 %d 轮无新漏洞产出（%s）", g.findingMisses, findingStage)
						log.Printf("[planner] task %s 连续 %d 轮无新漏洞产出，注入 %s 提醒", t.ID, g.findingMisses, findingStage)
						e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
							Summary: fmt.Sprintf("连续 %d 轮规划无新增漏洞，已自动向 planner 注入 %s 提醒。", g.findingMisses, findingStage)})
					case mHint != "":
						pivotHint = mHint
						councilReason = fmt.Sprintf("达到高危空窗元认知停滞阈值（%s）", metaStage)
						log.Printf("[planner] task %s 触发高危空窗元认知停滞反思 (%s)", t.ID, metaStage)
						e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
							Summary: "持续探索达到高危空窗阈值且未新增高危/严重实证，已自动触发元认知剑走偏锋破局反思。"})
					}
				}
				if councilReason != "" && e.onCouncilTrigger != nil {
					if tid, perr := strconv.ParseInt(t.ID, 10, 64); perr == nil && tid > 0 {
						e.onCouncilTrigger(tid, "stall", councilReason)
					}
				}
			}
		}
		log.Printf("[planner] task %s 规划中…(%s 触发)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("第 %d 轮规划", e.nextPlannerRound(t.ID))})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		triggers := t.drainTriggers()
		if pivotHint != "" {
			triggers = append(triggers, agent.TriggerEvent{Kind: "hint", Hints: []string{pivotHint}})
		}
		if trigger, ok := e.findingValidationTrigger(ectx, t); ok {
			triggers = append(triggers, trigger)
			if _, revision, _ := e.validationGoalSettlement(ectx, t, pendingResearch); revision != "" && revision != offeredValidationRevision {
				offeredValidationRevision = revision
				if validationRecheck == nil {
					validationRecheck = time.NewTimer(30 * time.Second)
				} else {
					resetPlannerTimer(validationRecheck, 30*time.Second)
				}
				validationRecheckC = validationRecheck.C
			}
		} else if summary, ok := e.taskFindingValidationSummary(ectx, t); ok {
			if hint := reviewBacklogHint(summary); hint != "" {
				triggers = append(triggers, agent.TriggerEvent{Kind: "hint", Hints: []string{hint}})
			}
		}
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		planEffort := "medium"
		if pivotHint != "" {
			planEffort = "high"
		}
		planCtx := llm.WithAdaptiveEffortHint(ectx, planEffort)
		allowed, waitOutage, lastOutageErr, isOutageProbe := e.outage.AcquireCall()
		if !allowed {
			if guardObserved && guard != nil {
				guard.restore(guardBefore)
			}
			if e.outage.ShouldEmitNotice() {
				log.Printf("[llm-outage] task %s planner skipped during upstream LLM cooldown (%v remaining): %s", t.ID, waitOutage.Round(time.Second), lastOutageErr)
				e.emitActivity(t, db.Activity{
					Worker:  "system",
					Kind:    "text",
					Summary: fmt.Sprintf("上游 LLM 通道连续异常，已触发熔断冷却（%s 后自动探活恢复）：%s", waitOutage.Round(time.Second), preview(lastOutageErr, 120)),
					Detail:  lastOutageErr,
				})
			}
			e.touch(t.ID)
			return
		}
		e.BeginPlannerCall(t.ID)
		e.BeginLLMCall(t.ID)
		met, reason, err := planner.Plan(planCtx, taskIDInt, e.m.assets, t.Store, e.executionGoal(t), triggers, emit)
		e.EndLLMCall(t.ID)
		e.EndPlannerCall(t.ID)
		if err == nil {
			if e.outage.RecordSuccess() {
				log.Printf("[llm-outage] task %s upstream LLM recovered on planner call", t.ID)
				e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: "上游 LLM 通道探活成功，已自动恢复任务规划与执行。"})
				if e.onLLMOutageAlert != nil {
					e.onLLMOutageAlert(false, 0, 0, "")
				}
			}
		} else if ectx.Err() == nil && isUpstreamLLMInfraError("", err) {
			if tripped, wait, cnt := e.outage.RecordInfraFailure(err); tripped && e.outage.ShouldEmitNotice() {
				log.Printf("[llm-outage] tripped after %d consecutive upstream LLM errors; cooling down %v: %v", cnt, wait, err)
				e.emitActivity(t, db.Activity{
					Worker:  "system",
					Kind:    "text",
					Summary: fmt.Sprintf("上游 LLM 连续 %d 次基础设施报错，已自动熔断并退避 %s 防空转与脏阻塞：%s", cnt, wait, preview(err.Error(), 120)),
					Detail:  err.Error(),
				})
				if e.onLLMOutageAlert != nil {
					e.onLLMOutageAlert(true, cnt, wait, err.Error())
				}
			}
		} else if isOutageProbe {
			e.outage.ReleaseProbe()
		}
		switch {
		case err != nil && ectx.Err() == nil:
			if guardObserved && guard != nil {
				// Transient Planner LLM failure did not commit a planning round; restore
				// the progress guard so an upstream outage cannot falsely trip no-progress.
				guard.restore(guardBefore)
			}
			log.Printf("[planner] task %s 规划出错: %v", t.ID, err)
			if e.proxyFailure != nil && isProxyFailure(err) {
				e.proxyFailure(t.ID, err)
			}
		case met:
			log.Printf("[planner] task %s 判定目标达成: %s", t.ID, reason)
			// 所有目标达成 → 用带守卫 CAS 持久化终态 done，避免覆盖并发 pause/timeout/failed。
			won, err := e.m.SetTaskStatusGuardedReason(t.ID, "done", db.StopReasonGoalMet)
			if err != nil {
				log.Printf("[planner] task %s 标记完成落库失败: %v", t.ID, err)
				return
			}
			if !won {
				log.Printf("[planner] task %s 目标达成时状态已切换，保留原状态", t.ID)
				return
			}
			// 任务已判完成 → 立刻取消在跑的 worker：它们手头的意图跑出来也没意义了。
			// 下一轮 worker 循环撞终态门就不再领新意图;被取消的这批走下方"任务已完成"分支
			// 归为 stopped(而非 blocked)。
			e.cancelExec(t.ID, agent.AbortGoalMet)
			e.notifyTaskInactive(t.ID)
		default:
			log.Printf("[planner] task %s 规划完成", t.ID)
			if ectx.Err() == nil {
				var postPending db.ResearchPendingSummary
				if leanModeOn {
					e.convergeAfterFindingValidationsIfReady(ectx, t, postPending)
				} else if pp, perr := t.Store.ResearchPendingSummary(ectx); perr == nil {
					e.convergeAfterFindingValidationsIfReady(ectx, t, pp)
				}
			}
		}
		e.touch(t.ID)
	}

	var lastPlanEnd time.Time
	consecutiveIdleHeartbeats := 0
	for {
		src := ""
		select {
		case <-ctx.Done():
			return
		case <-validationRecheckC:
			validationRecheckC = nil
			// The select may choose the timer even when a follow-up wake is queued.
			if len(t.notify) == 0 {
				e.trySettleValidationGoals(ctx, t, offeredValidationRevision)
			}
			continue
		case <-t.notify:
			src = "edge"
			consecutiveIdleHeartbeats = 0
			disarmValidationRecheck()
			// Prevent back-to-back planner spinning when workers are already busy;
			// skip cooldown immediately if no active intent remains.
			if e.plannerCooldown > 0 && e.debounce >= 500*time.Millisecond && !lastPlanEnd.IsZero() {
				if rem := e.plannerCooldown - time.Since(lastPlanEnd); rem > 0 {
					if active, err := t.Store.HasActiveIntent(); err == nil && active {
						cool := time.NewTimer(rem)
					waitCool:
						for {
							select {
							case <-ctx.Done():
								cool.Stop()
								return
							case <-t.notify:
								if stillActive, err := t.Store.HasActiveIntent(); err == nil && !stillActive {
									cool.Stop()
									break waitCool
								}
							case <-cool.C:
								break waitCool
							}
						}
					}
				}
			}
			runRound("edge") // worker 结束 / finding / kill / resume / seed 首轮
			lastPlanEnd = time.Now()
		case <-heartbeat.C:
			src = "heartbeat"
			hadActiveBefore, _ := t.Store.HasActiveIntent()
			beforeSnap, snapErrBefore := t.Store.ProgressMetrics(0)
			// 周期兜底:死锁兜底 + 唤醒去监督飞行中的 worker(steer/kill) + 周期复查。
			runRound("heartbeat")
			lastPlanEnd = time.Now()
			hasActiveAfter, _ := t.Store.HasActiveIntent()
			afterSnap, snapErrAfter := t.Store.ProgressMetrics(0)
			if !hadActiveBefore && !hasActiveAfter && snapErrBefore == nil && snapErrAfter == nil &&
				afterSnap.DistinctFacts == beforeSnap.DistinctFacts &&
				afterSnap.MaxFindingID == beforeSnap.MaxFindingID {
				consecutiveIdleHeartbeats++
				if consecutiveIdleHeartbeats == 3 {
					log.Printf("[planner] task %s 连续 %d 轮心跳产出 0 新意图且无活跃 Worker，自动拉长心跳退避防空烧", t.ID, consecutiveIdleHeartbeats)
					e.emitActivity(t, db.Activity{
						Worker:  "system",
						Kind:    "text",
						Summary: fmt.Sprintf("Planner 已连续 %d 轮心跳产出 0 个新意图且无运行中 Worker，已自动拉长心跳退避间隔防空烧 Token；新增提示、同步登录身份或手动恢复将立即唤醒。", consecutiveIdleHeartbeats),
					})
				}
			} else {
				consecutiveIdleHeartbeats = 0
			}
		}
		// 每次唤醒(边沿或心跳)后重臂心跳:连续 0 意图空转时指数退避（3x → 60m），任意边沿事件立即重置。
		nextInterval := plannerIdleHeartbeatInterval(interval, src, consecutiveIdleHeartbeats)
		resetPlannerTimer(heartbeat, nextInterval)
	}
}

func plannerIdleHeartbeatInterval(base time.Duration, src string, idleHeartbeats int) time.Duration {
	if src != "heartbeat" || idleHeartbeats < 3 {
		return base
	}
	if idleHeartbeats == 3 {
		d := base * 3
		if d > 30*time.Minute {
			return 30 * time.Minute
		}
		return d
	}
	d := 60 * time.Minute
	if base > d {
		return base
	}
	return d
}

func (e *Engine) closeWorkflowExecutionIfReady(t *Task) bool {
	if e.m == nil || e.m.pg == nil {
		return false
	}
	// Never prematurely close a task with workflow_finished while open goals
	// remain or coverage completeness still holds completion (also prevents
	// continue_agent_task from immediately closing newly added goals).
	if open, err := t.Store.HasOpenGoal(); err != nil || open {
		return false
	}
	if e.coverageHoldsCompletion(t) {
		return false
	}
	var enabled, hasSteps, allCollected bool
	if err := e.m.pg.QueryRow(`SELECT COALESCE(r.workflow_enabled,false),EXISTS(SELECT 1 FROM agent_task_steps s WHERE s.task_id=$1),COALESCE(bool_and(s.state NOT IN('queued','running') AND s.auto_collected),true) FROM agent_task_runs r LEFT JOIN agent_task_steps s ON s.task_id=r.task_id WHERE r.task_id=$1 GROUP BY r.workflow_enabled`, t.ID).Scan(&enabled, &hasSteps, &allCollected); err != nil || !enabled || !hasSteps || !allCollected {
		return false
	}
	active, err := t.Store.HasActiveIntent()
	if err != nil || active {
		return false
	}
	state := t.lifecycleSnapshot()
	if (state.Status != "running" && state.Status != "created") || state.Paused || state.Queued {
		return false
	}
	won, err := e.m.SetTaskStatusGuardedReason(t.ID, "done", db.StopReasonWorkflowFinished)
	if err != nil || !won {
		return false
	}
	e.notifyTaskInactive(t.ID)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "progress", Summary: "执行流程步骤已全部完成并收取，交回 Auto 进行独立任务验收"})
	return true
}

func (e *Engine) taskFindingValidationSummary(ctx context.Context, t *Task) (db.TaskFindingValidationSummary, bool) {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil {
		return db.TaskFindingValidationSummary{}, false
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return db.TaskFindingValidationSummary{}, false
	}
	summary, err := e.m.pg.TaskFindingValidationSummary(ctx, taskID)
	return summary, err == nil
}

// shouldThrottleWorkersForPendingReviews yields excess worker slots to
// background independent reviews once a task already has multiple findings
// (all live/static-submitted) waiting in finding_review_queue. Keeping 1
// worker active preserves forward progress on uncovered routes while
// preventing multiple tail workers from saturating the shared LLM gateway
// and pushing retester into 180s first-byte timeouts.
func shouldThrottleWorkersForPendingReviews(summary db.TaskFindingValidationSummary, runningWorkers int) bool {
	return summary.Total >= 3 && summary.AllSubmitted() && summary.PendingReviews > 0 && runningWorkers >= 1
}

// reviewBacklogHint builds a concise planner guidance hint when all reported
// findings are already validated and queued for independent review, curbing
// low-yield tail exploration so reviews can finish and converge cleanly.
func reviewBacklogHint(summary db.TaskFindingValidationSummary) string {
	if summary.Total < 3 || !summary.AllSubmitted() || summary.PendingReviews <= 0 {
		return ""
	}
	return fmt.Sprintf("【独立复核队列排队中，控制长尾扩散】本任务已有 %d/%d 条漏洞完成验证提交，其中 %d 条正在独立复核队列中等待确认（系统已自动保留 1 路主攻槽位、让出其余并发给复核）。请勿对已出洞接口或已多次失败的路径继续派生低价值长尾意图，仅在存在真正尚未覆盖的独立高价值入口（如 SSRF/内网探测或未测业务路由）时最多补充 1–2 个精简意图；若授权面高价值入口均已覆盖，本轮请产出 0 个意图等待复核自然收口。",
		summary.Validated, summary.Total, summary.PendingReviews)
}

func (e *Engine) findingValidationTrigger(ctx context.Context, t *Task) (agent.TriggerEvent, bool) {
	summary, ok := e.taskFindingValidationSummary(ctx, t)
	if !ok || !summary.AllSubmitted() || summary.PendingReviews > 0 || e.coverageHoldsCompletion(t) {
		return agent.TriggerEvent{}, false
	}
	return agent.TriggerEvent{
		Kind:   agent.TriggerFindingValidationsComplete,
		Detail: fmt.Sprintf("系统已核对：%d/%d 个已知漏洞均已提交当前版本的 finding_validations，且没有正在等待或执行的独立复核；请优先核对验证收尾条件。", summary.Validated, summary.Total),
	}, true
}

func (e *Engine) validationGoalSettlement(ctx context.Context, t *Task, pendingResearch db.ResearchPendingSummary) (int64, string, []db.ValidatedGoalMatch) {
	if ctx.Err() != nil || t == nil || t.Store == nil || pendingResearch.Blocking > 0 {
		return 0, "", nil
	}
	state := t.lifecycleSnapshot()
	if state.Status != "running" || state.Paused || state.Queued || e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) {
		return 0, "", nil
	}
	if active, err := t.Store.HasActiveIntent(); err != nil || active {
		return 0, "", nil
	}
	if open, err := t.Store.HasOpenGoal(); err != nil || !open {
		return 0, "", nil
	}
	summary, ok := e.taskFindingValidationSummary(ctx, t)
	if !ok || !summary.AllSubmitted() || summary.PendingReviews != 0 || e.coverageHoldsCompletion(t) {
		return 0, "", nil
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	revision, matches, err := t.Store.ValidatedGoalMatches(ctx, taskID)
	if err != nil || len(matches) == 0 {
		return 0, "", nil
	}
	return taskID, revision, matches
}

func (e *Engine) trySettleValidationGoals(ctx context.Context, t *Task, expectedRevision string) bool {
	pending, err := t.Store.ResearchPendingSummary(ctx)
	if err != nil {
		return false
	}
	taskID, revision, matches := e.validationGoalSettlement(ctx, t, pending)
	if revision == "" || (expectedRevision != "" && revision != expectedRevision) || !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	const reason = "系统在全部漏洞均已提交当前版本验证、无待复核且无剩余实质工作后自动按验证边界收尾，未判定达成"
	first := matches[0]
	if err := t.Store.SettleValidatedGoal(ctx, taskID, first.GoalID, first.FindingNodeID, first.GoalText, first.GoalVulnClass, reason, revision); err != nil {
		log.Printf("[planner] task %s 验证目标自动收尾失败: %v", t.ID, err)
		return false
	}
	return e.convergeAfterFindingValidationsIfReady(ctx, t, pending)
}

func (e *Engine) convergeAfterFindingValidationsIfReady(ctx context.Context, t *Task, pendingResearch db.ResearchPendingSummary) bool {
	if e == nil || e.m == nil || t == nil || t.Store == nil {
		return false
	}
	if open, err := t.Store.HasOpenGoal(); err != nil || open {
		return false
	}
	if pendingResearch.Blocking > 0 || e.coverageHoldsCompletion(t) {
		return false
	}
	active, err := t.Store.HasActiveIntent()
	if err != nil || active {
		return false
	}
	summary, ok := e.taskFindingValidationSummary(ctx, t)
	if !ok || !summary.AllSubmitted() || summary.PendingReviews > 0 {
		return false
	}
	state := t.lifecycleSnapshot()
	if (state.Status != "running" && state.Status != "created") || state.Paused || state.Queued || e.IsDeleting(t.ID) || e.isSettling(t.ID) {
		return false
	}
	won, err := e.m.SetTaskStatusGuardedReason(t.ID, "done", db.StopReasonFrontierEmpty)
	if err != nil || !won {
		return false
	}
	e.notifyTaskInactive(t.ID)
	e.emitActivity(t, db.Activity{
		Worker:  "system",
		Kind:    "text",
		Summary: fmt.Sprintf("所有探索意图已关闭且已发现的 %d/%d 个漏洞均已提交验证，任务自动收敛完成", summary.Validated, summary.Total),
	})
	return true
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, slot WorkerSlot) {
	name := slot.Name
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		var worker *agent.Worker
		var resolveErr error
		if slot.ProfileID > 0 {
			if e.workerResolve == nil {
				resolveErr = errors.New("pinned worker resolver unavailable")
			} else {
				worker, resolveErr = e.workerResolve(t, slot)
				if worker == nil && resolveErr == nil {
					resolveErr = errors.New("pinned worker resolver returned no worker")
				}
			}
			e.reportSlotAvailability(t, slot, resolveErr)
			if resolveErr != nil {
				worker = nil
			}
		} else {
			_, worker = e.snapshotFor(t)
		}
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务超时收尾中:不再领新意图(在跑的自行收尾,协调器等其 drain)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 任务已终态(done/failed/timeout):停止领取遗留意图,别在完成后空跑 frontier
		}
		if running := e.RunningWorkers(t.ID); running >= 1 {
			if summary, ok := e.taskFindingValidationSummary(ctx, t); ok && shouldThrottleWorkersForPendingReviews(summary, running) {
				if sleepCtx(ctx, 2000*time.Millisecond) {
					return
				}
				continue
			}
		}
		if !e.tryReserveSwarmSlot(t.ID) {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if allowed, waitOutage, _, isProbe := e.outage.AcquireCall(); !allowed {
			e.releaseSwarmSlot(t.ID)
			d := waitOutage
			if d > 15*time.Second {
				d = 15 * time.Second
			}
			if d < time.Second {
				d = time.Second
			}
			if sleepCtx(ctx, d) {
				return
			}
			continue
		} else if isProbe {
			// Always release half-open probe when the step returns (idempotent if
			// runIntent already called RecordSuccess/RecordInfraFailure); prevents
			// early-return paths (pause/cancel/delete/terminal) from deadlocking
			// llmOutageGuard.probeInFlight across all tasks.
			if !e.beginTaskOperation(t.ID) {
				e.outage.ReleaseProbe()
				e.releaseSwarmSlot(t.ID)
				return
			}
			claimed := func() bool {
				defer e.releaseSwarmSlot(t.ID)
				defer e.outage.ReleaseProbe()
				defer e.decInflight(t.ID)
				return e.runWorkerStep(ctx, t, name, worker)
			}()
			if !claimed && sleepCtx(ctx, 800*time.Millisecond) {
				return
			}
			continue
		}
		if !e.beginTaskOperation(t.ID) {
			e.releaseSwarmSlot(t.ID)
			return
		}
		claimed := func() bool {
			defer e.releaseSwarmSlot(t.ID)
			defer e.decInflight(t.ID)
			return e.runWorkerStep(ctx, t, name, worker)
		}()
		if !claimed && sleepCtx(ctx, 800*time.Millisecond) {
			return
		}
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent := e.claimNext(t, name)
	if intent == nil {
		return false
	}
	log.Printf("[worker %s] task %s 领取意图 #%d", name, t.ID, intent.ID)
	return e.runIntent(ctx, t, name, worker, intent, "", "")
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) bool {
	hasChatMessage := message != ""
	e.stampFirstRun(t) // 首次真正执行 → 盖 first_run_at + 算 deadline(仅带 timeout 的任务)
	e.touch(t.ID)
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false) // cancellable by Pause; 带任务 deadline
	emit := func(r db.Activity) {
		if r.Kind == "tool_result" && r.IsError && e.proxyFailure != nil && isGlobalProxyDialFailure(errors.New(r.Detail+" "+r.Summary)) {
			e.proxyFailure(t.ID, errors.New(r.Detail+" "+r.Summary))
		}
		e.emitActivityContext(ectx, t, r)
	}
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 领取后回退失败: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	if err := e.m.StartTaskRunSegment(t.ID); err != nil {
		log.Printf("[runtime] task %s start segment failed: %v", t.ID, err)
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	e.registerWork(intent.ID, workCancel)
	e.BeginWorkerCall(t.ID)
	defer e.EndWorkerCall(t.ID)
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	// nudges 有意建在 model_error 重跑循环之外:空转续跑的上限是「这条意图」的总量，
	// 重跑一轮不该把额度清零重来。
	hooks := steerHooks{
		drainForTool: func(name string) (string, bool) { return e.drainSteerForTool(iid, name) },
		analysisCheck: func() (string, error) {
			taskID, _ := strconv.ParseInt(t.ID, 10, 64)
			return e.pendingExecutorAnalysis(taskID, iid)
		},
		inner:  t.Guard.Hooks(),
		drain:  func() (string, bool) { return e.drainSteer(iid) },
		nudges: &atomic.Int64{},
		limit:  e.emptyTurnNudgeLimit(),
		label:  label,
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	runStarted := time.Now()
	workExecCtx := llm.WithAdaptiveEffortHint(workCtx, workerAdaptiveEffortForIntent(intent))
	e.BeginLLMCall(t.ID)
	var reason session.TerminalReason
	var wrote agent.WriteCounts
	var err error
	if hasChatMessage {
		reason, wrote, err = worker.ExecuteWithMessage(workExecCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
	} else {
		reason, wrote, err = worker.Execute(workExecCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
	}
	if err != nil && e.proxyFailure != nil && isProxyFailure(err) {
		e.proxyFailure(t.ID, err)
	}
	e.EndLLMCall(t.ID)
	// model_error 收场 → 额外重跑几次（退避后再试）。仅在意图仍属本 work、任务
	// 未暂停/未终止/未取消【且未进入收尾】时重试；否则让位给对应分支处理(收尾期不
	// 再重试,避免退避挤占其他 worker 的优雅收尾窗口)。
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		retryableWorkerModelError(reason, err) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s 意图 #%d model_error 收场，%v 后重试 (%d/%d)",
			name, t.ID, intent.ID, retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // 退避期间被取消（终止/暂停）→ 交给下方分支处理
		}
		// Step down adaptive effort to low on retry so transient timeouts recover quickly.
		retryExecCtx := llm.WithAdaptiveEffortHint(workCtx, "low")
		e.BeginLLMCall(t.ID)
		var retryWrote agent.WriteCounts
		if hasChatMessage {
			reason, retryWrote, err = worker.ExecuteWithMessage(retryExecCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message)
		} else {
			reason, retryWrote, err = worker.Execute(retryExecCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding)
		}
		wrote = mergeWriteCounts(wrote, retryWrote)
		if err != nil && e.proxyFailure != nil && isProxyFailure(err) {
			e.proxyFailure(t.ID, err)
		}
		e.EndLLMCall(t.ID)
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	killed := workCtx.Err() != nil && ectx.Err() == nil
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" {
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 暂停状态落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已暂停", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 取消栅栏落库失败: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 意图 #%d 已停止，等待取消清理", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// if a pause or process shutdown cancelled this run mid-flight, return the
	// intent to the frontier so it is re-claimed on resume/restart — preserving
	// its transcript without marking it blocked or poisoning Reflexion/LATS.
	if ectx.Err() != nil && (taskExecutionPaused(context.Cause(ectx)) || e.stopped.Load()) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 任务暂停/停机回退失败: %v", name, t.ID, intent.ID, err)
		} else if e.stopped.Load() {
			log.Printf("[worker %s] task %s 意图 #%d 因服务关闭退回队列(open)", name, t.ID, intent.ID)
		}
		return true
	}
	// 任务超时收尾的硬兜底 cancel(非 pause、非 kill)取消了本 run → 归为 exhausted(已收尾),
	// 不要误标 blocked。此时 worker 通常已在 settlement 阶段把结果写回。
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 超时收尾状态落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务超时收尾结束(exhausted)，写回 %s", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// 任务已判完成(done via 常规路径)→ 上面 cancelExec 取消了本 run。意图结果已无意义,
	// 标 stopped(不是 blocked),别污染已完成任务的意图状态。
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 因任务已完成而取消(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 意图 #%d planner 停止落库失败: %v", name, t.ID, intent.ID, err)
		}
		log.Printf("[worker %s] task %s 意图 #%d 被终止(stopped)", name, t.ID, intent.ID)
		e.cascadeUnsatisfiableIntents(t)
		e.touch(t.ID)
		t.Notify()
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
		if ectx.Err() == nil && isUpstreamLLMInfraError(reason, err) {
			if tripped, wait, cnt := e.outage.RecordInfraFailure(err); tripped && e.outage.ShouldEmitNotice() {
				log.Printf("[llm-outage] worker tripped after %d consecutive upstream LLM errors; cooling down %v: %v", cnt, wait, err)
				e.emitActivity(t, db.Activity{
					Worker:  "system",
					Kind:    "text",
					Summary: fmt.Sprintf("上游 LLM 连续 %d 次基础设施报错，已暂停新意图领取并退避 %s 自动探活：%s", cnt, wait, preview(err.Error(), 120)),
					Detail:  err.Error(),
				})
				if e.onLLMOutageAlert != nil {
					e.onLLMOutageAlert(true, cnt, wait, err.Error())
				}
			}
		} else {
			e.outage.ReleaseProbe()
		}
	} else {
		if e.outage.RecordSuccess() {
			log.Printf("[llm-outage] task %s upstream LLM recovered on worker %s", t.ID, name)
			e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: "上游 LLM 通道已恢复，自动继续执行队列中的意图。"})
			if e.onLLMOutageAlert != nil {
				e.onLLMOutageAlert(false, 0, 0, "")
			}
		}
	}
	// 上游 LLM 基础设施故障（404/503/429/stream_eof/max_tokens/轮询耗尽等）不是目标站
	// 行为也不是安全假设失败：在预算内退回 open 重排、保留已写回事实，避免级联阻塞下游
	// 意图或污染 Reflexion/LATS；超限后标 blocked(llm_infra_error) 待 LLM 恢复重开。
	// 超窗预算拒绝是确定性的：配置不变时重排只会以同样的估算再次失败，因此不退回
	// open，直接以 context_budget_exceeded 终态阻塞，待 LLM 配置变化后再重开。
	if intentInfraRequeueable(reason, err) {
		fails := e.bumpIntentInfraFailure(intent.ID)
		if fails <= maxIntentInfraRequeues && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.IsDeleting(t.ID) {
			if stateErr := transitionIntentState(t.Store, intent.ID, "running", "open"); stateErr != nil {
				log.Printf("[worker %s] task %s 意图 #%d 上游 LLM 异常退回队列失败: %v", name, t.ID, intent.ID, stateErr)
			} else {
				log.Printf("[worker %s] task %s 意图 #%d 因上游 LLM 异常暂退回队列(open, %d/%d)，保留写回(%s)且不污染 Reflexion/LATS: %v",
					name, t.ID, intent.ID, fails, maxIntentInfraRequeues, wrote, err)
				e.emitActivity(t, db.Activity{
					Worker:  "system",
					Kind:    "progress",
					Summary: fmt.Sprintf("意图 #%d 遭遇上游 LLM 故障，已自动退回队列重试 (%d/%d)：%s", intent.ID, fails, maxIntentInfraRequeues, preview(err.Error(), 120)),
					Detail:  err.Error(),
				})
				sleepCtx(ectx, time.Duration(fails)*2*time.Second)
				e.touch(t.ID)
				t.NotifyDone(intent.ID)
				return true
			}
		}
	}
	if err == nil || wrote.Facts > 0 || wrote.Findings > 0 {
		e.clearIntentInfraFailure(intent.ID)
	}
	// terminal分流：撞步数上限 ≠ 完成。max_turns→exhausted（规划者据此知道这个方向
	// 试过但没真正做完、需换角度，而非当成已覆盖永久跳过）；出错→blocked；正常→done。
	state := "done"
	switch {
	case err != nil:
		state = "blocked"
	case reason == session.ReasonMaxTurns:
		state = "exhausted"
		log.Printf("[worker %s] intent %d 撞步数上限(exhausted)，本次写回 %s", name, intent.ID, wrote)
	case reason == session.ReasonTimeout:
		state = "exhausted"
		log.Printf("[worker %s] intent %d 运行超时(exhausted)，收尾后写回 %s", name, intent.ID, wrote)
	}
	if err == nil && wrote.InvestigationApplied {
		progress := wrote.Investigation
		if state == "done" {
			switch {
			case progress != nil && progress.Validated && progress.Status == "complete" && reason == session.ReasonCompleted:
			case progress != nil && progress.Validated && progress.Status == "blocked":
				state = "blocked"
			default:
				state = "exhausted"
			}
		}
		if state == "exhausted" && progress != nil && progress.Validated && progress.Status == "continue" && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.IsDeleting(t.ID) {
			elapsedSec := int64(time.Since(runStarted).Seconds())
			const maxIntentContinuationWallSec = int64(1800)
			yielded := (wrote.Facts + wrote.Assets + wrote.Findings + wrote.Intelligence + wrote.Loot) > 0
			queued, resumeReason, resumeErr := t.Store.QueueInvestigationContinuationBounded(ectx, intent.ID, progress.RunID, 2, elapsedSec, maxIntentContinuationWallSec, yielded)
			if resumeErr != nil {
				log.Printf("[worker %s] intent %d 深入验证续跑排队失败: %v", name, intent.ID, resumeErr)
			} else if queued {
				log.Printf("[worker %s] intent %d 按检查点继续验证（有限续跑，本轮耗时 %ds）", name, intent.ID, elapsedSec)
				e.touch(t.ID)
				t.NotifyDone(intent.ID)
				return true
			} else {
				log.Printf("[worker %s] intent %d 交规划者判断：%s (本轮耗时 %ds)", name, intent.ID, resumeReason, elapsedSec)
			}
		}
	}
	if blockedReason := intentLLMBlockedReason(reason, err); state == "blocked" && blockedReason != "" {
		_ = t.Store.SetIntentBlockedReason(intent.ID, blockedReason)
		if blockedReason == db.IntentBlockedContextBudget {
			e.clearIntentInfraFailure(intent.ID)
			e.emitActivity(t, db.Activity{
				Worker:  "system",
				Kind:    "progress",
				Summary: fmt.Sprintf("意图 #%d 请求超出模型上下文预算，已停止重试；更换更大窗口模型或调低输出上限后自动重开：%s", intent.ID, preview(err.Error(), 120)),
				Detail:  err.Error(),
			})
		}
	} else {
		if stateErr := transitionIntentState(t.Store, intent.ID, "running", state); stateErr != nil {
			log.Printf("[worker %s] task %s 意图 #%d 终态 %s 落库失败: %v", name, t.ID, intent.ID, state, stateErr)
		}
	}
	log.Printf("[worker %s] task %s 意图 #%d 结束: %s (写回 %s)", name, t.ID, intent.ID, state, wrote)
	if state != "done" && !isUpstreamLLMInfraError(reason, err) {
		e.cascadeUnsatisfiableIntents(t)
	}
	e.afterWorkerIntentSettled(t, intent, state, wrote, err)
	if e.intentSettled != nil {
		e.intentSettled(t.ID, intent.ID, state, wrote)
	}
	e.touch(t.ID)
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	return true
}

// cascadeUnsatisfiableIntents settles open intents whose explicit depends_on
// prerequisites have reached a non-satisfiable terminal state so they do not
// remain permanently stuck in open and block workflow/task completion.
func (e *Engine) cascadeUnsatisfiableIntents(t *Task) {
	if e == nil || t == nil || t.Store == nil {
		return
	}
	blocked, err := t.Store.FailUnsatisfiableDependentIntents()
	if err != nil {
		log.Printf("[schedule] task %s 清理失效依赖意图失败: %v", t.ID, err)
		return
	}
	if len(blocked) == 0 {
		return
	}
	ids := make([]string, len(blocked))
	for i, id := range blocked {
		ids[i] = fmt.Sprintf("#%d", id)
	}
	msg := fmt.Sprintf("前置依赖意图已非完成终态，自动将下游等待意图 %s 标为 blocked（dependency_failed），避免永久挂起。", strings.Join(ids, "、"))
	log.Printf("[schedule] task %s %s", t.ID, msg)
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: msg})
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	owner := node.Owner
	var worker *agent.Worker
	if value, ok := e.slotPlans.Load(t.ID); ok {
		if plan, ok := value.(map[string]int64); ok {
			if profileID, pinned := plan[owner]; pinned && profileID > 0 {
				if e.workerResolve == nil {
					return fmt.Errorf("意图所属的 LLM 配置 #%d 不可用：pinned worker resolver unavailable", profileID)
				}
				worker, err = e.workerResolve(t, WorkerSlot{Name: owner, ProfileID: profileID})
				if err != nil || worker == nil {
					if err == nil {
						err = errors.New("worker resolver returned no worker")
					}
					return fmt.Errorf("意图所属的 LLM 配置 #%d 不可用：%w", profileID, err)
				}
			}
		}
	}
	if worker == nil {
		_, worker = e.snapshotFor(t)
		if worker == nil {
			return fmt.Errorf("worker 尚未就绪")
		}
	}
	if e.IsPaused(t.ID) || e.isSettling(t.ID) {
		return fmt.Errorf("任务当前已暂停或正在收尾，无法继续执行意图")
	}
	changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "running")
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 意图不再是 paused 状态", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	release = false // ownership of the admission passes to the task-tracked goroutine
	runTaskRoutine(rt, func(runCtx context.Context) {
		defer e.decInflight(t.ID)
		e.runIntent(runCtx, t, "chat", worker, node, requestID, agentMessage)
	})
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_schedule", "paused_by_user", "paused_by_orchestrator", "paused_by_proxy", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted", "shutdown":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	if d <= 0 {
		return ctx.Err() != nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return true
	case <-t.C:
		return false
	}
}

func (e *Engine) claimNext(t *Task, name string) *db.Node {
	fr, _ := t.Store.Frontier(20)
	for _, in := range fr {
		if ok, _ := t.Store.ClaimIntent(in.ID, name); ok {
			return in
		}
	}
	return nil
}

// Shutdown drains every task-owned routine before its manager closes the DB.
func (e *Engine) Shutdown() {
	e.deleteMu.Lock()
	e.stopped.Store(true)
	e.runtimeMu.Lock()
	ids := make([]string, 0, len(e.runtimes))
	for id := range e.runtimes {
		ids = append(ids, id)
	}
	e.runtimeMu.Unlock()
	e.deleteMu.Unlock()
	for _, id := range ids {
		e.cancelExec(id, agent.AbortShutdown)
	}
	e.runtimeMu.Lock()
	for _, id := range ids {
		if rt := e.runtimes[id]; rt != nil {
			rt.cancel(agent.AbortShutdown)
		}
	}
	e.runtimeMu.Unlock()
	for _, id := range ids {
		e.stopTaskWithCause(id, agent.AbortShutdown)
	}
}
