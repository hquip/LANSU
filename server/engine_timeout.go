package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/llmrec"
)

// 任务级超时协调器(见 docs/任务级超时与收尾设计.md §4/§8.5)。
// 绝对墙钟:每个带 timeout 的任务一个定时 goroutine,到点驱动有序收尾时序:
//   ① settling → ② worker 停领新意图 / ③ planner 丢弃普通 notify
//   ④ 等在跑 worker drain(受 grace) → ⑤ 终局一轮 planner 判定 → ⑥ 定终态(带守卫)

const (
	settleDrainGrace     = 90 * time.Second // 等在跑 worker 优雅收尾的上限;超过则硬 cancel
	deadlinePollInterval = 2 * time.Second  // deadline 未盖章/LLM 未就绪时的轮询间隔
	deadlineMaxSleep     = 30 * time.Second // 单次最长睡眠(便于周期复查终态)
)

// ---------- settling 状态 ----------

func (e *Engine) isSettling(taskID string) bool {
	v, _ := e.settling.Load(taskID)
	b, _ := v.(bool)
	return b
}

// markSettling flips settling on; returns true only for the first caller.
func (e *Engine) markSettling(taskID string) bool {
	_, loaded := e.settling.LoadOrStore(taskID, true)
	return !loaded
}

// ---------- 在跑计数(worker.Execute + planner.Plan),用于 drain ----------

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// beginTaskOperation atomically registers a task-owned operation unless deletion
// has already installed its barrier. The delete handler can therefore wait for
// inflight==0 without a check-then-start race recreating files after cleanup.
func (e *Engine) beginTaskOperation(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// ---------- deadline ----------

// taskDeadline returns the task's absolute deadline (unix). Prefers the in-process
// map (stamped this session); falls back to the DB-loaded value (restart), seeding
// the map. 0 = no timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
	}
	deadlineAt := t.lifecycleSnapshot().DeadlineAt
	if deadlineAt > 0 {
		e.deadline.Store(t.ID, deadlineAt)
		return deadlineAt
	}
	return 0
}

// resetTimeoutRevival clears only the per-run timeout state after PostgreSQL has
// atomically committed timeout -> running and reset first_run_at/deadline_at. The
// configured TimeoutSeconds remains on Task, so the next real Planner/Worker run
// stamps a fresh full budget. coordStarted is reset because the coordinator that
// produced the timeout has already completed (or is in its final return path).
func (e *Engine) resetTimeoutRevival(taskID string) {
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
}

// stampFirstRun records first_run_at + deadline_at + window progress baseline on
// the FIRST real run (LLM ready) of a timeout window, once per process.
// Concurrent callers wait until the first caller finishes capturing the baseline
// and storing the deadline so workers never snapshot an empty task clock.
func (e *Engine) stampFirstRun(t *Task) {
	if t.TimeoutSeconds <= 0 {
		return
	}
	done := make(chan struct{})
	if existing, loaded := e.stamped.LoadOrStore(t.ID, done); loaded {
		if ch, ok := existing.(chan struct{}); ok {
			<-ch
		}
		return
	}
	ok := false
	defer func() {
		if !ok {
			e.stamped.CompareAndDelete(t.ID, done)
		}
		close(done)
	}()
	var baseline db.TimeoutProgressBaseline
	if t.Store != nil {
		if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil && taskID > 0 {
			if sample, captured := e.progressSampleFor(t, taskID, 0); captured {
				baseline = timeoutProgressBaselineFromSample(sample)
			}
		}
	}
	dl, err := e.m.StampTaskFirstRunWithBaseline(t.ID, baseline)
	if err != nil {
		log.Printf("[deadline] task %s 盖章 first_run 失败: %v", t.ID, err)
		return
	}
	if dl > 0 {
		e.deadline.Store(t.ID, dl)
		log.Printf("[deadline] task %s 首次运行,截止于 %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
	ok = true
}

func timeoutProgressBaselineFromSample(s progressSample) db.TimeoutProgressBaseline {
	return db.TimeoutProgressBaseline{
		Captured:          true,
		DistinctFacts:     s.distinctFacts,
		AttackSurface:     s.attackSurface,
		SurfaceKnown:      s.surfaceKnown,
		EvidenceReady:     s.evidenceReady,
		ConfirmedFindings: s.confirmedFindings,
		FindingCursor:     s.findingCursor,
	}
}

// windowMadeProgress reports whether the timeout window produced real new
// information gain over its starting baseline: new deduped confirmed facts, new
// live findings, finding promotions to evidence_ready/confirmed, or a widened
// attack surface (only when both baseline and current surface counts are known).
// An uncaptured baseline (e.g. a pre-upgrade task) is treated as unknown so
// historical facts/findings cannot trigger a spurious extra window.
func windowMadeProgress(current progressSample, baseline db.TimeoutProgressBaseline) bool {
	if !baseline.Captured {
		return false
	}
	if current.distinctFacts > baseline.DistinctFacts ||
		current.newFindings > 0 ||
		current.evidenceReady > baseline.EvidenceReady ||
		current.confirmedFindings > baseline.ConfirmedFindings {
		return true
	}
	if baseline.SurfaceKnown && current.surfaceKnown && current.attackSurface > baseline.AttackSurface {
		return true
	}
	return false
}

// tryTimeoutAutoResume decides whether a task hitting its wall-clock deadline
// should automatically start a fresh bounded timeout window instead of entering
// terminal timeout. It requires: non-paused/non-terminal state, remaining auto-
// resume budget, at least one unfinished intent, and real new progress during
// the just-ended window.
func (e *Engine) tryTimeoutAutoResume(t *Task) bool {
	if e == nil || e.m == nil || t == nil || t.TimeoutSeconds <= 0 || t.Store == nil {
		return false
	}
	if e.IsDeleting(t.ID) || e.IsPaused(t.ID) {
		return false
	}
	if e.inflightCount(t.ID) > 0 {
		e.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: "任务到达超时上限：仍有在途执行未完成退出，跳过自动续跑并进入超时收尾",
		})
		return false
	}
	state := t.lifecycleSnapshot()
	if isTerminalStatus(state.Status) || state.Paused {
		return false
	}
	maxResumes := e.m.TimeoutAutoResumeMax()
	if maxResumes <= 0 {
		return false
	}
	if state.TimeoutAutoResumeCount >= maxResumes {
		e.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: fmt.Sprintf("任务到达超时上限：已达自动续跑上限（%d/%d），进入超时收尾", state.TimeoutAutoResumeCount, maxResumes),
		})
		return false
	}
	unfinished, err := t.Store.CountUnfinishedIntents()
	if err != nil {
		log.Printf("[deadline] task %s 读取未完成意图数失败，跳过自动续跑: %v", t.ID, err)
		return false
	}
	if unfinished <= 0 {
		e.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: "任务到达超时上限：已无未完成意图，进入超时收尾",
		})
		return false
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || taskID <= 0 {
		return false
	}
	current, ok := e.progressSampleFor(t, taskID, state.TimeoutProgressBaseline.FindingCursor)
	if !ok {
		return false
	}
	if !windowMadeProgress(current, state.TimeoutProgressBaseline) {
		e.emitActivity(t, db.Activity{
			Worker:  "system",
			Kind:    "text",
			Summary: "任务到达超时上限：上一时间窗无真实新进展，停止自动续跑并进入超时收尾",
		})
		return false
	}
	if e.timeoutAutoResume == nil {
		return false
	}
	resumed, _, err := e.timeoutAutoResume(t)
	if err != nil {
		log.Printf("[deadline] task %s 自动续跑失败，回落超时收尾: %v", t.ID, err)
		return false
	}
	return resumed
}

// clockCtx layers the task's TaskClock (absolute deadline) onto a run's context so
// worker/planner can clamp their wall-clock budget and pick per-run vs task-timeout
// wrap-up words. final marks the coordinator-driven terminal planner round.
func (e *Engine) clockCtx(base context.Context, t *Task, final bool) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final})
}

// ---------- 协调器 ----------

func needsNoResultCoordinator(t *Task) bool {
	state := t.lifecycleSnapshot()
	return t.NoResultSeconds > 0 && (state.NoResultCheckedAt == 0 || state.StopReason == db.StopReasonNoResult)
}

// startDeadlineCoordinator launches the per-task deadline timer once (idempotent).
// Called from Run() and from the restart reload path, so non-active timeout tasks
// still get settled after their deadline even without live planner/worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || (t.TimeoutSeconds <= 0 && !needsNoResultCoordinator(t)) {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	token := new(int)
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, token); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	runTaskRoutine(rt, func(loopCtx context.Context) {
		defer func() {
			// A terminal task may be revived while this routine is returning. Only
			// remove our own marker, then ensure that revival has a coordinator.
			if e.coordStarted.CompareAndDelete(t.ID, token) && loopCtx.Err() == nil && !e.isSettling(t.ID) && !isTerminalStatus(e.m.TaskStatus(t.ID)) {
				e.startDeadlineCoordinator(ctx, t)
			}
		}()
		e.deadlineCoordinator(loopCtx, t)
	})
}

// deadlineCoordinator watches both the absolute deadline and the one-shot active
// runtime checkpoint. Only the absolute deadline keeps counting through pauses.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	for {
		if ctx.Err() != nil || isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return
		}
		state := t.lifecycleSnapshot()
		if state.NoResultCheckedAt > 0 && state.StopReason == db.StopReasonNoResult {
			// Recover a committed failed checkpoint interrupted during settling.
			e.settleTask(ctx, t, db.StopReasonNoResult)
			return
		}
		nap := deadlineMaxSleep
		if dl := e.taskDeadline(t); dl > 0 {
			remaining := time.Until(time.Unix(dl, 0))
			if remaining <= 0 {
				e.settleTask(ctx, t, db.StopReasonDeadline)
				return
			}
			nap = min(nap, remaining)
		} else if t.TimeoutSeconds > 0 {
			nap = deadlinePollInterval
		}
		if t.NoResultSeconds > 0 && state.NoResultCheckedAt == 0 {
			remaining := noResultRemaining(t.NoResultSeconds, state, time.Now().Unix())
			if remaining <= 0 {
				stop, err := e.checkNoResultCheckpoint(t)
				if err != nil {
					log.Printf("[no-result] task %s 检查失败: %v", t.ID, err)
					nap = deadlinePollInterval // DB errors never count as zero findings.
				} else if stop {
					e.settleTask(ctx, t, db.StopReasonNoResult)
					return
				}
			} else {
				nap = min(nap, remaining)
			}
		}
		if t.TimeoutSeconds <= 0 && (t.NoResultSeconds <= 0 || t.lifecycleSnapshot().NoResultCheckedAt > 0) {
			return
		}
		if sleepCtx(ctx, nap) {
			return
		}
	}
}

// checkNoResultCheckpoint serializes the decision with terminal transitions and
// revival. Once marked, later findings cannot reverse the decision.
func (e *Engine) checkNoResultCheckpoint(t *Task) (bool, error) {
	e.m.taskStateMu.Lock()
	defer e.m.taskStateMu.Unlock()
	state := t.lifecycleSnapshot()
	if state.NoResultCheckedAt > 0 || isTerminalStatus(state.Status) || noResultRemaining(t.NoResultSeconds, state, time.Now().Unix()) > 0 {
		return false, nil
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return false, err
	}
	minimum := max(1, t.NoResultMinFindings)
	count, stop, checked, err := e.m.pg.CheckNoResultCheckpoint(context.Background(), id, minimum, t.NoResultMinSeverity)
	if err != nil || checked == nil {
		return false, err
	}
	t.updateLifecycle(func(s *taskLifecycleState) {
		s.NoResultCheckedAt = checked.Unix()
		if stop {
			s.StopReason = db.StopReasonNoResult
		}
	})
	severity := t.NoResultMinSeverity
	if severity == "" {
		severity = "不限"
	} else {
		severity += "及以上"
	}
	summary := fmt.Sprintf("无成果检查通过：达标漏洞 %d/%d（等级%s），任务继续运行，之后不再检查", count, minimum, severity)
	if stop {
		runtime := taskRunSeconds(state.ActiveRunSeconds, state.RunSegmentStartedAt, checked.Unix(), state.Status, state.Paused, state.Queued) - state.NoResultBaseSeconds
		summary = fmt.Sprintf("无成果止损：已运行 %s，达标漏洞 %d/%d（等级%s），任务自动停止", time.Duration(runtime)*time.Second, count, minimum, severity)
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
	return stop, nil
}

// settleTask runs the ordered settle sequence once (§4 steps ①–⑥).
func (e *Engine) settleTask(ctx context.Context, t *Task, reason string) {
	if !e.markSettling(t.ID) {
		return
	}
	log.Printf("[deadline] task %s 进入收尾时序,原因=%s", t.ID, reason)

	// ④ 等在跑 worker/planner drain(在跑 run 因夹逼的 MaxDuration 自行进收尾);
	// 超过 grace 仍未清空 → 硬 cancel 该任务 exec ctx(settling-aware 分支正确归类)。
	// 无成果止损触发时并没有迫近的 DeadlineUnix 截断在途 worker，立即取消在途 exec
	// 上下文并仅保留短暂落库窗口，避免再白烧 90 秒 LLM Token。
	grace := settleDrainGrace
	if reason == db.StopReasonNoResult {
		e.cancelExec(t.ID, agent.AbortNoResultStop)
		grace = 5 * time.Second
	}
	hardStop := time.Now().Add(grace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[deadline] task %s drain 超时(%s),硬取消在跑 run", t.ID, grace)
			cause := agent.AbortSettleDrainTimeout
			if reason == db.StopReasonNoResult {
				cause = agent.AbortNoResultStop
			}
			e.cancelExec(t.ID, cause)
			_ = sleepCtx(ctx, 3*time.Second) // 给 worker 分支一点时间落库/归类
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return // 引擎整体关停
		}
	}

	// ④.5 任务级超时自动续跑判定(仅 deadline 超时,不含无成果止损):
	// 在在跑 worker 全部 drain 落库后检查上一时间窗是否有真实新进展、仍有未完成意图且未达上限。
	if reason == db.StopReasonDeadline && e.tryTimeoutAutoResume(t) {
		return
	}

	// ⑤ 终局一轮 planner(任务超时词,最后目标判定,不产新意图)。
	met := e.runFinalPlannerRound(ctx, t, reason)
	if !e.beginTaskOperation(t.ID) {
		return
	}
	defer e.decInflight(t.ID)

	// ⑥ 定终态(带守卫):met → done(completed);否则 timeout。若常规路径已先落 done,
	// 守卫(SetTaskStatusGuarded)会拒绝覆盖,保留 completed 语义。
	status := "timeout"
	if met {
		status = "done"
		reason = db.StopReasonGoalMet
	}
	won, err := e.m.SetTaskStatusGuardedReason(t.ID, status, reason)
	switch {
	case err != nil:
		log.Printf("[deadline] task %s 落终态失败: %v", t.ID, err)
	case won:
		e.notifyTaskInactive(t.ID)
		log.Printf("[deadline] task %s 收尾完成,终态=%s", t.ID, status)
	default:
		// Do not call notifyTaskInactive here: a concurrent revive may have
		// already transitioned the task back to running.
		log.Printf("[deadline] task %s 收尾时状态已变更，保留原状态", t.ID)
	}
}

// runFinalPlannerRound drives exactly ONE terminal planner round with the
// task-timeout planner words (final goal judgment; no new intents). Waits for the
// LLM to be ready (bounded by ctx and finalPlannerWaitCap) so a permanently
// exhausted failover chain cannot wedge the task in settling forever.
const finalPlannerWaitCap = 15 * time.Second

func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task, reason string) (met bool) {
	if e.IsDeleting(t.ID) {
		return false
	}
	planner, _ := e.snapshotFor(t)
	waitUntil := time.Now().Add(finalPlannerWaitCap)
	for planner == nil {
		if !time.Now().Before(waitUntil) {
			log.Printf("[deadline] task %s 终局规划等待可用 LLM 超时(%v)，直接落终态", t.ID, finalPlannerWaitCap)
			return false
		}
		if sleepCtx(ctx, deadlinePollInterval) {
			return false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return false
		}
		if e.IsDeleting(t.ID) {
			return false
		}
		planner, _ = e.snapshotFor(t)
	}
	// 独立 ctx(不挂 execCancel,避免 pause/硬 cancel 打断这最后一轮),带 Final 注入任务超时词并保留任务录制归属。
	fctx := llmrec.WithTaskID(e.clockCtx(ctx, t, true), t.ID)
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	emit := func(r db.Activity) { e.emitActivityContext(fctx, t, r) }
	label := "任务超时收尾"
	if reason == db.StopReasonNoResult {
		label = "无成果止损收尾"
	}
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: fmt.Sprintf("%s·终局判定(第 %d 轮)", label, e.nextPlannerRound(t.ID))})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginPlannerCall(t.ID)
	defer e.EndPlannerCall(t.ID)
	e.BeginLLMCall(t.ID)
	met, decision, err := planner.Plan(fctx, tTaskID, e.m.assets, t.Store, e.executionGoal(t), t.drainTriggers(), emit)
	e.EndLLMCall(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s 终局规划出错: %v", t.ID, err)
	} else if met {
		log.Printf("[deadline] task %s 终局判定目标达成: %s", t.ID, decision)
	}
	return met
}
