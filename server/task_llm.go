package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/llmpool"
	"lansu/llmrec"
	"xbai/harness"
	"xbai/llm"
	"xbai/transcript"
)

type taskAgentBundle struct {
	expID          int64
	runtime        *taskLLMRuntime // goal decomposition runtime
	plannerRuntime *taskLLMRuntime
	workerRuntime  *taskLLMRuntime
	mainRuntime    *taskLLMRuntime
	pl             *agent.Planner
	wk             *agent.Worker
	main           *agent.MainAgent
	pinnedWorkers  map[int64]*agent.Worker
}

type llmAuditProfile struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
	Model  string `json:"model"`
}

type llmTransitionAudit struct {
	Mode     string           `json:"mode"` // automatic | manual | exhausted
	Reason   string           `json:"reason"`
	Previous *llmAuditProfile `json:"previous,omitempty"`
	Next     *llmAuditProfile `json:"next,omitempty"`
}

type llmActivityMetadata struct {
	LLMTransition llmTransitionAudit `json:"llm_transition"`
}

type taskLLMRuntime struct {
	s            *Server
	taskID       string
	agentKey     string
	pinProfileID *int64
}

type taskLLMError struct {
	taskID         string
	chainExhausted bool
	cause          error
}

func (e *taskLLMError) Error() string {
	if e.chainExhausted {
		return fmt.Sprintf("task %s LLM profile chain exhausted: %v", e.taskID, e.cause)
	}
	return e.cause.Error()
}

func (e *taskLLMError) Unwrap() error { return e.cause }

func isTaskLLMRuntimeError(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target)
}

func isTaskLLMChainExhausted(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target) && target.chainExhausted
}

// isQuotaExhaustedError is intentionally strict. A generic 429, auth error,
// network failure, or 5xx does not rotate providers; the response must explicitly
// identify quota, credits, billing balance, or payment exhaustion.
func isQuotaExhaustedError(err error) bool {
	return err != nil && agent.IsQuotaExhaustedMessage(err.Error())
}

type taskLLMSelection struct {
	task      *Task
	profileID int64
	revision  int64
	provider  llm.RequestProvider
	// retry 是这次选中的配置解析出来的重试参数(profile 覆盖 → 全局策略 → 内置默认)。
	// 同 provider 安全窗口重试按它走,所以换了 profile 就换一套重试节奏。
	retry agent.RetryConfig
}

type taskLLMStreamHooks struct {
	current    func() (taskLLMSelection, error)
	exhaust    func(taskLLMSelection, error) (db.TaskLLMTransition, error)
	transition func(taskLLMSelection, db.TaskLLMTransition, error)
}

// taskLLMDBTimeout bounds every database lookup or failover transition made on
// the LLM routing hot path so a stalled database cannot hang model invocations.
var taskLLMDBTimeout = 5 * time.Second

func taskLLMQueryContext(parent context.Context) (context.Context, context.CancelFunc) {
	if parent == nil {
		parent = context.Background()
	}
	timeout := taskLLMDBTimeout
	if timeout <= 0 {
		return context.WithCancel(parent)
	}
	return context.WithTimeout(parent, timeout)
}

// current resolves the provider this role runs on. Pinned workers use only their
// assigned profile; legacy task agents use Agent 绑定 → 任务 LLM 配置链 → 全局/环境配置.
// 绑定优先于任务链：某个角色被显式指定了模型，就一直跑在那个模型上；绑定不存在或
// 构建失败时才降级到任务链，任务链为空时再降级到全局配置。
// 返回的 profile id 只有走任务链时才非零 —— streamTaskLLM 以此判断额度错误是否
// 应该推进任务的故障转移状态（绑定/全局路径不改任务链状态，沿用既有语义）。
func (r *taskLLMRuntime) current() (taskLLMSelection, error) {
	return r.currentContext(context.Background())
}

func (r *taskLLMRuntime) currentContext(ctx context.Context) (taskLLMSelection, error) {
	if ctx != nil {
		if err := ctx.Err(); err != nil {
			return taskLLMSelection{}, err
		}
	}
	dbCtx, cancel := taskLLMQueryContext(ctx)
	defer cancel()
	if r.pinProfileID != nil {
		// Pinned worker runtimes are exclusive: resolve their profile before
		// touching bindings or the task failover state. A missing or invalid
		// profile is an error, never an invitation to use another model.
		prov, cfg, ok, err := r.s.providerForProfileContext(dbCtx, *r.pinProfileID)
		if err != nil {
			return taskLLMSelection{}, err
		}
		if !ok {
			return taskLLMSelection{}, fmt.Errorf("LLM profile #%d is missing or invalid", *r.pinProfileID)
		}
		t, _ := r.s.m.Task(r.taskID)
		return taskLLMSelection{task: t, provider: prov, retry: cfg.Retry}, nil
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return taskLLMSelection{}, err
	}
	pt, err := r.s.m.pg.GetTaskContext(dbCtx, taskNum)
	if err != nil {
		return taskLLMSelection{}, err
	}
	if pt == nil {
		return taskLLMSelection{}, fmt.Errorf("task %s not found", r.taskID)
	}
	r.s.syncTaskLLMState(pt)
	t, _ := r.s.m.Task(r.taskID)
	sel := taskLLMSelection{task: t, revision: pt.LLMChainRevision}
	if prov, cfg, ok, bindErr := r.s.agentBindingProviderContext(dbCtx, r.agentKey); bindErr != nil {
		return sel, bindErr
	} else if ok {
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	if len(pt.LLMProfileIDs) > 0 {
		if pt.ActiveLLMProfileID == nil {
			return sel, &taskLLMError{taskID: r.taskID, chainExhausted: true, cause: errors.New("all selected profiles are quota exhausted")}
		}
		sel.profileID = *pt.ActiveLLMProfileID
		prov, cfg, ok, profErr := r.s.providerForProfileContext(dbCtx, sel.profileID)
		if profErr != nil {
			return sel, profErr
		}
		if !ok {
			return sel, fmt.Errorf("LLM profile #%d is missing or invalid", sel.profileID)
		}
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	prov, cfg, ok := r.s.globalProvider()
	if !ok {
		return sel, fmt.Errorf("task %s has no available fallback LLM provider", r.taskID)
	}
	sel.provider, sel.retry = prov, cfg.Retry
	return sel, nil
}

// activeCfg resolves the task's currently-active LLM config, mirroring current()'s
// source precedence (agent binding → active chain profile → global). Read-only and
// best-effort: ok=false when nothing resolves, leaving the per-setting fallback to
// the caller. If failover switches profiles, the change takes effect on the next
// agent run (a fresh Session is built per run in captureRun).
func (r *taskLLMRuntime) activeCfg() (agent.Config, bool) {
	dbCtx, cancel := taskLLMQueryContext(context.Background())
	defer cancel()
	if r.pinProfileID != nil {
		_, cfg, ok, _ := r.s.providerForProfileContext(dbCtx, *r.pinProfileID)
		return cfg, ok
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return agent.Config{}, false
	}
	pt, err := r.s.m.pg.GetTaskContext(dbCtx, taskNum)
	if err != nil || pt == nil {
		return agent.Config{}, false
	}
	if _, cfg, ok, bindErr := r.s.agentBindingProviderContext(dbCtx, r.agentKey); bindErr == nil && ok {
		return cfg, true
	}
	if len(pt.LLMProfileIDs) > 0 && pt.ActiveLLMProfileID != nil {
		if _, cfg, ok, _ := r.s.providerForProfileContext(dbCtx, *pt.ActiveLLMProfileID); ok {
			return cfg, true
		}
	}
	if _, cfg, ok := r.s.globalProvider(); ok {
		return cfg, true
	}
	return agent.Config{}, false
}

// nonStreaming reports whether the task's currently-active LLM source is set to
// non-streaming. Unresolvable → streaming (false), the safe default.
func (r *taskLLMRuntime) nonStreaming() bool {
	cfg, ok := r.activeCfg()
	return ok && !cfg.Stream
}

// maxTokens returns the currently-active source's per-reply output cap.
// Unresolvable → 0, i.e. send no cap, matching the pre-setting behaviour.
func (r *taskLLMRuntime) maxTokens() int {
	cfg, _ := r.activeCfg() // 未解析出配置时是零值 0
	return cfg.MaxTokens
}

// emptyTurnRetries returns the currently-active source's empty-response retry
// count (0 = default 2, <0 = disabled).
func (r *taskLLMRuntime) emptyTurnRetries() int {
	cfg, _ := r.activeCfg()
	return cfg.Retry.EmptyAttempts
}

func parseTaskID(id string) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid task id %q", id)
	}
	return n, nil
}

// streamHooks builds the failover/exhaustion callbacks shared by Stream and
// Complete: how to read the current profile selection, how to mark it quota
// exhausted, and how to emit a failover transition.
func (r *taskLLMRuntime) streamHooks(ctx context.Context) taskLLMStreamHooks {
	return taskLLMStreamHooks{
		current: func() (taskLLMSelection, error) {
			return r.currentContext(ctx)
		},
		exhaust: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			dbCtx, cancel := taskLLMQueryContext(ctx)
			defer cancel()
			taskNum, _ := parseTaskID(r.taskID)
			transition, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevisionContext(dbCtx, taskNum, selection.profileID, selection.revision, cause.Error())
			if err != nil {
				return transition, err
			}
			if pt, getErr := r.s.m.pg.GetTaskContext(dbCtx, taskNum); getErr == nil && pt != nil {
				r.s.syncTaskLLMState(pt)
			}
			return transition, nil
		},
		transition: func(selection taskLLMSelection, transition db.TaskLLMTransition, cause error) {
			r.s.emitTaskLLMTransitionContext(ctx, selection.task, transition, cause)
		},
	}
}

func (r *taskLLMRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return streamTaskLLM(ctx, r.taskID, req, r.streamHooks(ctx))
}

// Complete is the non-streaming counterpart of Stream. A non-streaming call is
// atomic — it never delivers partial output — so every failure is safe to retry
// on the same provider or fail over to the next profile without risking
// duplicated model output or tool execution (the "committed" bookkeeping the
// streaming path needs is unnecessary here).
func (r *taskLLMRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return completeTaskLLM(ctx, r.taskID, req, r.streamHooks(ctx))
}

func completeTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) (llm.ChatMessage, string, llm.TokenUsage, error) {
	for {
		if err := ctx.Err(); err != nil {
			return llm.ChatMessage{}, "", llm.TokenUsage{}, err
		}
		selection, err := hooks.current()
		if err != nil {
			return llm.ChatMessage{}, "", llm.TokenUsage{}, err
		}
		var (
			msg     llm.ChatMessage
			sr      string
			usage   llm.TokenUsage
			callErr error
		)
		// 同 provider 安全窗口重试:非流式调用要么整体成功、要么整体失败,没有
		// 中途已交付输出的问题,所以任何瞬时失败都可原样重试。
		retries, backoffOf := sameProviderRetryPolicy(selection.retry)
		for attempt := 0; ; attempt++ {
			msg, sr, usage, callErr = selection.provider.Complete(ctx, req)
			if callErr != nil && ctx.Err() == nil &&
				attempt < retries && isRetryableStreamError(callErr) {
				backoff := backoffOf(attempt)
				log.Printf("[task-llm] task %s 非流式调用失败,%v 后同 provider 重试 (%d/%d): %v",
					taskID, backoff, attempt+1, retries, callErr)
				if sleepCtx(ctx, backoff) {
					break // 退避期间 ctx 取消 → 停止重试
				}
				continue
			}
			break
		}
		if callErr == nil {
			return msg, sr, usage, nil
		}
		// profileID=0: 显式链已被清空;非额度错误:透传。二者都不改任务 failover 状态。
		if selection.profileID == 0 || !isQuotaExhaustedError(callErr) {
			return llm.ChatMessage{}, "", llm.TokenUsage{}, callErr
		}
		transition, markErr := hooks.exhaust(selection, callErr)
		if markErr != nil {
			return llm.ChatMessage{}, "", llm.TokenUsage{}, fmt.Errorf("mark profile quota exhausted after %v: %w", callErr, markErr)
		}
		if transition.Advanced && !transition.Stale && hooks.transition != nil {
			hooks.transition(selection, transition, callErr)
		}
		if !transition.Stale && transition.NextProfileID == nil {
			return llm.ChatMessage{}, "", llm.TokenUsage{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: callErr}
		}
		// 没有任何输出交付给调用方,换下一个 profile 重放同一逻辑请求是安全的。
	}
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		for {
			if err := ctx.Err(); err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			selection, err := hooks.current()
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			committed := false
			var pending []llm.StreamEvent
			var streamErr error
			retries, backoffOf := sameProviderRetryPolicy(selection.retry)
			// 同 provider 安全窗口重试:committed 之前(还没向调用方交付任何输出)
			// 的瞬时失败可以原样重放,不会重复模型输出或工具执行。committed 之后、
			// ctx 取消、或确定性/额度错误则跳出,交给下方原有的透传/故障转移逻辑。
			for attempt := 0; ; attempt++ {
				committed = false
				pending = nil
				streamErr = nil
				for event, err := range selection.provider.Stream(ctx, req) {
					if err != nil {
						streamErr = err
						break
					}
					if !committed && !streamEventCommitsOutput(event) {
						pending = append(pending, event)
						continue
					}
					if !committed {
						for _, buffered := range pending {
							if !yield(buffered, nil) {
								return
							}
						}
						pending = nil
						committed = true
					}
					if !yield(event, nil) {
						return
					}
				}
				if streamErr != nil && !committed && ctx.Err() == nil &&
					attempt < retries && isRetryableStreamError(streamErr) {
					backoff := backoffOf(attempt)
					log.Printf("[task-llm] task %s 提交前流失败,%v 后同 provider 重试 (%d/%d): %v",
						taskID, backoff, attempt+1, retries, streamErr)
					if sleepCtx(ctx, backoff) {
						break // 退避期间 ctx 取消 → 停止重试
					}
					continue
				}
				break
			}
			if streamErr == nil {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				return
			}
			// profileID=0 means the explicit chain was cleared while this stable task
			// bundle was still in use. Agent/global fallback errors follow the legacy
			// behavior and never mutate task failover state.
			if selection.profileID == 0 || !isQuotaExhaustedError(streamErr) {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				yield(llm.StreamEvent{}, streamErr)
				return
			}
			transition, markErr := hooks.exhaust(selection, streamErr)
			if markErr != nil {
				cause := fmt.Errorf("mark profile quota exhausted after %v: %w", streamErr, markErr)
				if committed {
					// Output may already have driven tool execution. Report the persistence
					// failure, but classify it as router-handled so the worker does not
					// replay the entire intent and duplicate those side effects.
					yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, cause: cause})
				} else {
					yield(llm.StreamEvent{}, cause)
				}
				return
			}
			if transition.Advanced && !transition.Stale && hooks.transition != nil {
				hooks.transition(selection, transition, streamErr)
			}
			if committed || (!transition.Stale && transition.NextProfileID == nil) {
				yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: streamErr})
				return
			}
			// No event reached the caller, so replaying the same logical request on
			// the next profile cannot duplicate model output or tool execution.
		}
	}
}

func streamEventCommitsOutput(event llm.StreamEvent) bool {
	switch event.Type {
	case llm.SETextDelta, llm.SEThinkingDelta, llm.SEToolInputJSON:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageStop:
		return true
	case llm.SEMessageDelta:
		return event.StopReason != ""
	default:
		return false
	}
}

// 提交前安全窗口内、对同一 provider 的【默认】重试次数。SDK 的 doStream 只重试建连
// 阶段(拿到 200 之前);流一旦开始,中途断流 / overloaded / 流内 429 等瞬时故障会直接
// 冒泡成 model_error,零重试。只要一个 token 都还没交给调用方(!committed),重放
// 完全相同的请求就不会重复模型输出或工具副作用,因此这里补一层同 provider 退避重试,
// 把这类抖动挡在意图整体重跑之前。可被 LLM 配置的重试覆盖/全局重试策略改写。
const sameProviderStreamRetries = 2

// sameProviderRetryBackoff 是第 attempt 次重试前的【默认】退避(0.5s、1s…,上限 4s),
// 与 SDK 的指数梯度同风格但封顶更小,避免拖住 worker 的收尾/取消响应。
// 以变量形式暴露,便于测试将退避置零。
var sameProviderRetryBackoff = func(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

// sameProviderRetryPolicy 解析这次调用用哪套同 provider 重试参数:配置里设了次数就
// 用配置的(负数 = 关掉这层重试),设了间隔就把指数退避换成固定间隔,两者都没设时
// 与改可配之前逐字节一致。
func sameProviderRetryPolicy(r agent.RetryConfig) (retries int, backoff func(int) time.Duration) {
	retries, backoff = sameProviderStreamRetries, sameProviderRetryBackoff
	if r.StreamAttempts != 0 {
		retries = max(r.StreamAttempts, 0)
	}
	if r.StreamInterval > 0 {
		d := r.StreamInterval
		backoff = func(int) time.Duration { return d }
	}
	return retries, backoff
}

// isRetryableStreamError 判断「提交前的流失败」是否值得在同一 provider 上重放。
// 瞬时的传输中断 / 供应商过载 / 限流会自行恢复,可安全重试;而以下三类不重试:
//   - 额度耗尽:交给 profile 故障转移处理,别在这里白烧重试
//   - 上下文过长:相同请求重放也没用,交给 harness 的 reactive 压缩兜底
//   - 4xx 确定性拒绝(400/401/403/404/422):到哪个 provider 都一样会失败
func isRetryableStreamError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, llmpool.ErrExhausted) || isQuotaExhaustedError(err) {
		return false
	}
	var httpErr *llm.HTTPFailure
	if errors.As(err, &httpErr) {
		switch httpErr.Status {
		case 400, 401, 403, 404, 413, 422:
			return false
		}
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "status 413") || strings.Contains(s, "http 413") {
		return false
	}
	if harness.IsContextBudgetError(err) {
		return false
	}
	for _, marker := range []string{
		"status 400", "status 401", "status 403", "status 404", "status 422",
		"http 400", "http 401", "http 403", "http 404", "http 422",
		"model_not_found", "is not supported", "invalid_api_key",
	} {
		if strings.Contains(s, marker) {
			return false
		}
	}
	// 其余(传输 reset/EOF/timeout、408/429/5xx、流内 error 事件如 anthropic
	// overloaded_error 等)一律视为瞬时,允许重试。
	return true
}

// CompactionWindow mirrors current()'s precedence so the context window always
// matches the provider the role will actually stream on.
func (r *taskLLMRuntime) CompactionWindow() int {
	dbCtx, cancel := taskLLMQueryContext(context.Background())
	defer cancel()
	if r.pinProfileID != nil {
		if _, cfg, ok, _ := r.s.providerForProfileContext(dbCtx, *r.pinProfileID); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	if _, cfg, ok, err := r.s.agentBindingProviderContext(dbCtx, r.agentKey); err == nil && ok {
		return cfg.CompactionWindow()
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	chain, err := r.s.m.pg.TaskLLMProfilesContext(dbCtx, taskNum)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	if len(chain) == 0 {
		if _, cfg, ok := r.s.globalProvider(); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	minimum := 0
	for _, entry := range chain {
		if cfg, ok := r.s.loadProfileConfigContext(dbCtx, entry.ProfileID); ok {
			window := cfg.CompactionWindow()
			if minimum == 0 || window < minimum {
				minimum = window
			}
		}
	}
	if minimum == 0 {
		return (agent.Config{}).CompactionWindow()
	}
	return minimum
}

func routeBudgetsForProvider(ctx context.Context, prov llm.RequestProvider, cfg agent.Config) []llm.RouteBudget {
	if prov != nil {
		if budgets := llm.ResolveRouteBudgets(ctx, prov); len(budgets) > 0 {
			return budgets
		}
	}
	return []llm.RouteBudget{{
		Model:               strings.TrimSpace(cfg.Model),
		ContextWindowTokens: cfg.CompactionWindow(),
		MaxTokens:           cfg.MaxTokens,
	}}
}

// RouteBudgets exposes every reachable route's model, context window, and
// max_tokens reservation to the embedded xbai harness using bounded DB queries.
func (r *taskLLMRuntime) RouteBudgets() []llm.RouteBudget {
	return r.RouteBudgetsContext(context.Background())
}

// RouteBudgetsContext is the context-aware variant of RouteBudgets so callers
// propagate request deadlines/cancellations into task-routing DB lookups.
func (r *taskLLMRuntime) RouteBudgetsContext(ctx context.Context) []llm.RouteBudget {
	if r == nil || r.s == nil || r.s.m == nil {
		return nil
	}
	dbCtx, cancel := taskLLMQueryContext(ctx)
	defer cancel()
	if r.pinProfileID != nil {
		if prov, cfg, ok, _ := r.s.providerForProfileContext(dbCtx, *r.pinProfileID); ok {
			return routeBudgetsForProvider(dbCtx, prov, cfg)
		}
		return nil
	}
	if prov, cfg, ok, err := r.s.agentBindingProviderContext(dbCtx, r.agentKey); err == nil && ok {
		return routeBudgetsForProvider(dbCtx, prov, cfg)
	}
	var profileIDs []int64
	var activeID *int64
	if t, ok := r.s.m.Task(r.taskID); ok && t != nil {
		snap := t.llmStateSnapshot()
		activeID = snap.ActiveID
		profileIDs = append(profileIDs, snap.ProfileIDs...)
	}
	if r.s.m.pg != nil {
		if taskNum, err := parseTaskID(r.taskID); err == nil {
			if chain, err := r.s.m.pg.TaskLLMProfilesContext(dbCtx, taskNum); err == nil {
				profileIDs = profileIDs[:0]
				for _, entry := range chain {
					if entry.Status == "ready" {
						profileIDs = append(profileIDs, entry.ProfileID)
					}
				}
				if len(profileIDs) == 0 {
					for _, entry := range chain {
						profileIDs = append(profileIDs, entry.ProfileID)
					}
				}
			}
		}
	}
	if len(profileIDs) > 0 {
		ordered := make([]int64, 0, len(profileIDs))
		if activeID != nil {
			for _, id := range profileIDs {
				if id == *activeID {
					ordered = append(ordered, id)
					break
				}
			}
		}
		for _, id := range profileIDs {
			if activeID != nil && id == *activeID {
				continue
			}
			ordered = append(ordered, id)
		}
		out := make([]llm.RouteBudget, 0, len(ordered))
		for _, id := range ordered {
			if prov, cfg, ok, _ := r.s.providerForProfileContext(dbCtx, id); ok {
				out = append(out, routeBudgetsForProvider(dbCtx, prov, cfg)...)
			} else if cfg, ok := r.s.loadProfileConfigContext(dbCtx, id); ok {
				out = append(out, routeBudgetsForProvider(dbCtx, nil, cfg)...)
			}
		}
		if len(out) > 0 {
			return out
		}
		return nil
	}
	if prov, cfg, ok := r.s.globalProvider(); ok {
		return routeBudgetsForProvider(dbCtx, prov, cfg)
	}
	return nil
}

// agentBindingProvider resolves the profile a role is explicitly bound to
// (agents.llm_profile_id) — the highest-precedence level for task agents. ok=false
// when the role has no binding or the bound profile no longer builds, so callers
// fall through to the task chain. A bound profile stays exclusive unless
// llm_pool_bind_fallback is on, which is what poolForBinding encodes.
func (s *Server) agentBindingProvider(agentKey string) (llm.RequestProvider, agent.Config, bool) {
	prov, cfg, ok, _ := s.agentBindingProviderContext(context.Background(), agentKey)
	return prov, cfg, ok
}

func (s *Server) agentBindingProviderContext(ctx context.Context, agentKey string) (llm.RequestProvider, agent.Config, bool, error) {
	id, err := s.effectiveProfileForAgentContext(ctx, agentKey, nil)
	if err != nil {
		return nil, agent.Config{}, false, err
	}
	if id == nil {
		return nil, agent.Config{}, false, nil
	}
	prov, cfg, ok, err := s.providerForProfileContext(ctx, *id)
	if err != nil {
		return nil, agent.Config{}, false, err
	}
	if !ok {
		return nil, agent.Config{}, false, nil
	}
	return s.poolForBindingContext(ctx, *id, prov, cfg), cfg, true, nil
}

// globalProvider returns the process-wide provider (persisted active profile or
// environment config) — the last resort once a role has neither a binding nor a
// task chain.
func (s *Server) globalProvider() (llm.RequestProvider, agent.Config, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, false
	}
	return s.llmProv, s.llmCfg, true
}

// taskRuntimeAvailable reports whether every listed role can resolve a provider
// under the runtime precedence in current(): the role's own binding first, then
// the task chain, then global. An exhausted chain is a hard stop for unbound
// roles rather than a silent fall through to global — same as current().
func (s *Server) taskRuntimeAvailable(t *Task, agentKeys ...string) bool {
	if t == nil || len(agentKeys) == 0 {
		return false
	}
	state := t.llmStateSnapshot()
	unboundReady := false
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID != nil {
			_, _, unboundReady = s.providerForProfile(*state.ActiveID)
		}
	} else {
		_, _, unboundReady = s.globalProvider()
	}
	for _, key := range agentKeys {
		if _, _, ok := s.agentBindingProvider(key); ok {
			continue
		}
		if !unboundReady {
			return false
		}
	}
	return true
}

func (s *Server) invalidateTaskAgents() {
	s.taskAgentMu.Lock()
	old := s.taskAgents
	s.taskAgents = map[string]*taskAgentBundle{}
	s.taskAgentMu.Unlock()
	for _, bundle := range old {
		if bundle != nil && bundle.pl != nil {
			bundle.pl.ClearTask(bundle.expID)
		}
	}
}

func (s *Server) dropTaskAgents(id string) {
	s.taskAgentMu.Lock()
	bundle := s.taskAgents[id]
	delete(s.taskAgents, id)
	s.taskAgentMu.Unlock()
	if bundle != nil && bundle.pl != nil {
		bundle.pl.ClearTask(bundle.expID)
	}
}

func (s *Server) agentsForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		return bundle
	}
	goalRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "goals"}
	plannerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner"}
	role := s.taskExecutionAgent(t.ID)
	proxy, ca := s.taskProxy(t.ID)
	proxyProvider := func() string { address, _ := s.taskProxy(t.ID); return address }
	workerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: role}
	mainRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "mainagent"}
	tx := transcript.NewConversationStore(filepath.Join(s.m.dir, "transcripts"))
	window := workerRuntime.CompactionWindow()
	wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window, s.agentMaxTurns(role))
	wk.SetExecutionRole(role)
	wk.SetFindingRecorder(s.evidenceStore())
	wk.SetFindingJudge(s.findingJudgeFor(workerRuntime, "task-router"))
	wk.SetCompactionWindowResolver(workerRuntime.CompactionWindow)
	wk.SetNonStreaming(workerRuntime.nonStreaming)           // 按任务当前激活 profile 的流式开关(每轮读)
	wk.SetMaxTokens(workerRuntime.maxTokens)                 // 同上,输出上限也跟随当前激活 profile
	wk.SetEmptyTurnRetries(workerRuntime.emptyTurnRetries)   // 同上,空转/仅思考重试次数跟随当前策略
	wk.SetAuxFastModelResolver(s.auxProvider)                // 可选辅助快模型(浅层侦察/收尾自适应降档)
	wk.SetAdaptiveContextEnabled(s.m.AdaptiveContextEnabled) // xbai 上下文归档(平台级开关,每 run 读)
	wk.SetRunTimeout(time.Duration(s.agentRunSeconds(role)) * time.Second)
	wk.SetProxy(proxy, ca)
	wk.SetProxyProvider(proxyProvider)
	wk.SetWebSearch(s.webSearchFor(role))
	wk.SetConstraintInject(s.constraintInjectWorker) // 操作约束注入 worker(可配置,默认开)
	pl := agent.NewPlanner(plannerRuntime, "task-router", s.m.dir, tx, plannerRuntime.CompactionWindow(), s.agentMaxTurns("planner"))
	pl.SetExecutionAgent(role)
	pl.SetGuard(t.Guard)
	pl.SetRunTimeout(time.Duration(s.agentRunSeconds("planner")) * time.Second)
	pl.SetFindingRecorder(s.evidenceStore())
	pl.SetCompactionWindowResolver(plannerRuntime.CompactionWindow)
	pl.SetNonStreaming(plannerRuntime.nonStreaming)
	pl.SetMaxTokens(plannerRuntime.maxTokens)
	pl.SetEmptyTurnRetries(plannerRuntime.emptyTurnRetries)
	pl.SetAuxFastModelResolver(s.auxProvider)
	pl.SetAdaptiveContextEnabled(s.m.AdaptiveContextEnabled) // xbai 上下文归档(平台级开关,每 run 读)
	pl.SetKillWork(s.engine.KillWork)
	pl.SetSteerWork(s.engine.SteerWork)
	pl.SetProxy(proxy, ca)
	pl.SetProxyProvider(proxyProvider)
	pl.SetWebSearch(s.webSearchFor("planner"))
	pl.SetConstraintInject(s.constraintInjectPlanner) // 操作约束注入 planner(可配置,默认开)
	// cold-digest §7: 冷节点后台压缩。若配置了轻量辅助模型(aux_llm_profile_id)优先走
	// 辅助模型以大幅降本提速，否则回退任务主路由(plannerRuntime)。
	if auxProv, auxModel, ok := s.auxProvider(); ok {
		pl.SetCompactor(agent.NewCompactor(auxProv, auxModel))
	} else {
		pl.SetCompactor(agent.NewCompactor(plannerRuntime, "task-router"))
	}
	main := agent.NewMainAgent(mainRuntime, "task-router", s.m.dir, tx, mainRuntime.CompactionWindow(), s.agentMaxTurns("mainagent"))
	main.SetGuard(t.Guard)
	main.SetFindingRecorder(s.evidenceStore())
	main.SetCompactionWindowResolver(mainRuntime.CompactionWindow)
	main.SetNonStreaming(mainRuntime.nonStreaming)
	main.SetMaxTokens(mainRuntime.maxTokens)
	main.SetEmptyTurnRetries(mainRuntime.emptyTurnRetries)
	main.SetAdaptiveContextEnabled(s.m.AdaptiveContextEnabled) // xbai 上下文归档(平台级开关,每 run 读)
	main.SetProxy(proxy, ca)
	main.SetProxyProvider(proxyProvider)
	main.SetWebSearch(s.webSearchFor("mainagent"))
	main.SetSteerWork(s.engine.SteerWork) // steer_work：人对运行中 work 实时纠偏
	bundle := &taskAgentBundle{
		expID:   t.ExpID,
		runtime: goalRuntime, plannerRuntime: plannerRuntime, workerRuntime: workerRuntime,
		mainRuntime: mainRuntime, pl: pl, wk: wk, main: main, pinnedWorkers: map[int64]*agent.Worker{},
	}
	s.taskAgents[t.ID] = bundle
	return bundle
}

func (s *Server) workerForTaskSlot(t *Task, slot WorkerSlot) (*agent.Worker, error) {
	if slot.ProfileID <= 0 {
		return nil, errors.New("worker slot is not pinned")
	}
	_, cfg, ok := s.providerForProfile(slot.ProfileID)
	if !ok {
		return nil, fmt.Errorf("LLM profile #%d is missing or invalid", slot.ProfileID)
	}
	s.taskAgentMu.Lock()
	bundle := s.taskAgents[t.ID]
	s.taskAgentMu.Unlock()
	if bundle == nil {
		bundle = s.agentsForTask(t)
	}
	s.taskAgentMu.Lock()
	defer s.taskAgentMu.Unlock()
	if current := s.taskAgents[t.ID]; current != nil {
		bundle = current
	}
	if bundle.pinnedWorkers == nil {
		bundle.pinnedWorkers = make(map[int64]*agent.Worker)
	}
	if worker := bundle.pinnedWorkers[slot.ProfileID]; worker != nil {
		return worker, nil
	}
	id := slot.ProfileID
	role := s.taskExecutionAgent(t.ID)
	runtime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: role, pinProfileID: &id}
	tx := transcript.NewConversationStore(filepath.Join(s.m.dir, "transcripts"))
	worker := agent.NewWorker(runtime, cfg.Model, s.m.dir, tx, runtime.CompactionWindow(), s.agentMaxTurns(role))
	worker.SetExecutionRole(role)
	worker.SetFindingRecorder(s.evidenceStore())
	worker.SetFindingJudge(s.findingJudgeFor(runtime, cfg.Model))
	worker.SetCompactionWindowResolver(runtime.CompactionWindow)
	worker.SetNonStreaming(runtime.nonStreaming)
	worker.SetMaxTokens(runtime.maxTokens)
	worker.SetEmptyTurnRetries(runtime.emptyTurnRetries)
	worker.SetAuxFastModelResolver(s.auxProvider)
	worker.SetAdaptiveContextEnabled(s.m.AdaptiveContextEnabled)
	worker.SetRunTimeout(time.Duration(s.agentRunSeconds(role)) * time.Second)
	proxy, ca := s.taskProxy(t.ID)
	worker.SetProxy(proxy, ca)
	worker.SetProxyProvider(func() string { address, _ := s.taskProxy(t.ID); return address })
	worker.SetWebSearch(s.webSearchFor(role))
	worker.SetConstraintInject(s.constraintInjectWorker)
	bundle.pinnedWorkers[id] = worker
	return worker, nil
}

func (s *Server) findingJudgeFor(fallback llm.RequestProvider, fallbackModel string) agent.FindingJudgeFunc {
	return agent.NewLLMFindingJudge(func(ctx context.Context) (llm.RequestProvider, string, bool) {
		if cfg, err := s.loadAgentRuntime(); err == nil {
			if !cfg.FindingJudgeEnabled() {
				return nil, "", false
			}
			if cfg.FindingJudgeProfileID > 0 {
				if prov, pcfg, ok := s.providerForProfile(cfg.FindingJudgeProfileID); ok && prov != nil {
					return prov, pcfg.Model, true
				}
			}
		}
		if auxProv, auxModel, ok := s.auxProvider(); ok && auxProv != nil {
			return auxProv, auxModel, true
		}
		if fallback != nil {
			return fallback, fallbackModel, true
		}
		return nil, "", false
	})
}

func (s *Server) syncTaskLLMState(pt *db.Task) {
	if pt == nil {
		return
	}
	id := fmt.Sprintf("%d", pt.ID)
	s.m.mu.Lock()
	if task := s.m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	s.m.mu.Unlock()
}

func (s *Server) emitTaskLLMTransition(t *Task, transition db.TaskLLMTransition, cause error) {
	s.emitTaskLLMTransitionContext(context.Background(), t, transition, cause)
}

func (s *Server) emitTaskLLMTransitionContext(ctx context.Context, t *Task, transition db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	dbCtx, cancel := taskLLMQueryContext(ctx)
	defer cancel()
	previous := s.llmAuditProfileContext(dbCtx, transition.PreviousProfileID)
	var next *llmAuditProfile
	if transition.NextProfileID != nil {
		next = s.llmAuditProfileContext(dbCtx, *transition.NextProfileID)
	}
	mode := "automatic"
	kind := "llm_switch"
	summary := fmt.Sprintf("%s 额度不足", llmAuditProfileLabel(previous))
	if transition.NextProfileID != nil {
		summary += fmt.Sprintf("，后续调用切换到 %s", llmAuditProfileLabel(next))
	} else {
		mode = "exhausted"
		kind = "llm_failover"
		summary += "，配置链已耗尽"
	}
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: mode, Reason: cause.Error(), Previous: previous, Next: next,
	}})
	s.engine.emitActivityContext(ctx, t, db.Activity{Worker: "system", Kind: kind, IsError: transition.ChainExhausted, Summary: summary, Detail: cause.Error(), Metadata: metadata})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}

func (s *Server) llmAuditProfile(id int64) *llmAuditProfile {
	dbCtx, cancel := taskLLMQueryContext(context.Background())
	defer cancel()
	return s.llmAuditProfileContext(dbCtx, id)
}

func (s *Server) llmAuditProfileContext(ctx context.Context, id int64) *llmAuditProfile {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	p, err := s.m.pg.ProfileByIDContext(ctx, id)
	if err != nil || p == nil {
		return &llmAuditProfile{ID: id, Name: fmt.Sprintf("配置 #%d", id)}
	}
	return &llmAuditProfile{ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model}
}

func llmAuditProfileLabel(profile *llmAuditProfile) string {
	if profile == nil {
		return "默认配置"
	}
	name := profile.Name
	if name == "" {
		name = fmt.Sprintf("配置 #%d", profile.ID)
	}
	detail := []string{}
	if profile.Format != "" {
		detail = append(detail, profile.Format)
	}
	if profile.Model != "" {
		detail = append(detail, profile.Model)
	}
	if len(detail) == 0 {
		return name
	}
	return fmt.Sprintf("%s（%s）", name, strings.Join(detail, " / "))
}

func sameOptionalID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *Server) emitManualTaskLLMSwitch(t *Task, previousID, nextID *int64) db.Activity {
	previous := (*llmAuditProfile)(nil)
	next := (*llmAuditProfile)(nil)
	if previousID != nil {
		previous = s.llmAuditProfile(*previousID)
	}
	if nextID != nil {
		next = s.llmAuditProfile(*nextID)
	}
	summary := fmt.Sprintf("用户手动将任务 LLM 从 %s 切换到 %s", llmAuditProfileLabel(previous), llmAuditProfileLabel(next))
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "manual", Reason: "用户手动切换任务 LLM", Previous: previous, Next: next,
	}})
	return s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: metadata})
}
