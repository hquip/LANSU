package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/memory"
)

// Scheduler drives P3 triggers: on each tick it fires due interval triggers and
// scans for new findings / newly-met goals (any task) to fire event triggers.
// Each fire enqueues a NEW conversation on the agent's per-agent trigger queue
// (StartTriggeredRun): fires for the same agent run one at a time in FIFO order,
// distinct agents still run concurrently. State is persisted (per-trigger last_fire
// + finding watermark + fired-goal set) so a restart resumes without double-firing.
// Triggers only attach to CUSTOM agents.
type Scheduler struct {
	s         *Server
	pg        *db.DB
	tick      time.Duration
	startedAt time.Time
}

const (
	schedKeyLastFinding    = "last_verified_finding_event_v1" // watermark: max finding node id fired for
	schedKeyFiredGoals     = "fired_goals"                    // JSON array of goal node ids already fired
	schedKeyLastTimeout    = "last_timeout_id"                // watermark: max task id fired for task timeout
	schedKeyLastToolCall   = "last_toolcall_id"               // watermark: max activity id fired for tool call
	schedKeyLastTaskCreate = "last_taskcreate_id"             // watermark: max task id fired for task create
	schedKeyLastEvoGovern  = "evolution_last_govern_unix"     // last unix timestamp of automatic memory soft-deprecation
	schedKeyLastEvoAuto    = "evolution_last_auto_cycle_unix" // last unix timestamp of Self-Evolution 2.0 autonomous cycle
	schedKeyLastLogPrune   = "operational_logs_last_prune"    // last unix timestamp of server_logs / kb_retrieval_logs pruning

	evolutionGovernInterval = 6 * time.Hour
	operationalPrunePeriod  = 6 * time.Hour
	serverLogsKeepDays      = 30
	kbRetrievalLogsKeepDays = 90
	maxPersistedFiredGoals  = 5000
)

func newScheduler(s *Server) *Scheduler {
	return &Scheduler{s: s, pg: s.m.pg, tick: 5 * time.Second, startedAt: time.Now()}
}

// Run loops until ctx is done, ticking the scheduler. Started once from server New.
func (sc *Scheduler) Run(ctx context.Context) {
	if sc.pg == nil {
		return
	}
	sc.init()
	t := time.NewTicker(sc.tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sc.s.reconcileConcurrency() // 并发上限:有空位就把排队任务补位启动
			sc.step(ctx)
		}
	}
}

// init seeds the watermarks on first run so pre-existing findings/goals don't all
// fire at once — only events created AFTER the scheduler first starts count.
func (sc *Scheduler) init() {
	if sc.mustState(schedKeyLastFinding) == "" {
		var maxID int64
		if evs, err := sc.pg.NewFindingsSince(0); err == nil {
			for _, e := range evs {
				if e.CursorID > maxID {
					maxID = e.CursorID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyFiredGoals) == "" {
		set := map[int64]bool{}
		if evs, err := sc.pg.MetGoals(); err == nil {
			for _, e := range evs {
				set[e.NodeID] = true
			}
		}
		sc.saveFiredGoalSet(set)
	}
	if sc.mustState(schedKeyLastTimeout) == "" {
		var maxID int64
		if evs, err := sc.pg.TimedOutTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastTimeout, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastToolCall) == "" {
		var maxID int64
		if evs, err := sc.pg.NewToolCallsSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
	}
	if sc.mustState(schedKeyLastTaskCreate) == "" {
		var maxID int64
		if evs, err := sc.pg.NewTasksSince(0); err == nil {
			for _, e := range evs {
				if e.NodeID > maxID {
					maxID = e.NodeID
				}
			}
		}
		_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
	}
}

func (sc *Scheduler) step(ctx context.Context) {
	sc.maybeGovernEvolution()
	sc.maybePruneOperationalLogs(ctx)
	sc.maybeRunEvolutionAutomation(ctx)
	sc.s.pollDueCommitIntelRepos(ctx)
	sc.fireTaskSchedules()
	triggers, err := sc.pg.ListEnabledTriggers()
	if err != nil {
		return
	}
	if len(triggers) == 0 {
		return
	}
	sc.fireIntervals(triggers)
	sc.fireFindings(triggers)
	sc.fireGoals(triggers)
	sc.fireTaskTimeouts(triggers)
	sc.fireToolCalls(triggers)
	sc.fireTaskCreates(triggers)
}

// fireIntervals fires triggers whose interval has elapsed since last_fire.
func (sc *Scheduler) fireIntervals(triggers []*db.AgentTrigger) {
	now := time.Now()
	for _, tr := range triggers {
		if tr.IntervalSec <= 0 {
			continue
		}
		due := tr.LastFire == nil || now.Sub(*tr.LastFire) >= time.Duration(tr.IntervalSec)*time.Second
		if !due {
			continue
		}
		_ = sc.pg.TouchTriggerFire(tr.ID)
		ctx := "\n\n【本次为定时触发】" + now.Format(" 2006-01-02 15:04:05 MST")
		sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("定时触发 · %s", now.Format("15:04")), tr.IntervalMessage+ctx, 0, false, "", "")
	}
}

// fireFindings fires on_finding triggers for findings above the persisted
// watermark (monotonic node id → no double-fire across restarts).
func (sc *Scheduler) fireFindings(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnFinding {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastFinding), 10, 64)
	events, err := sc.pg.NewFindingsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark whether or not any on_finding trigger is active: a
	// finding fires only for triggers live at the moment it appears. Otherwise a
	// trigger enabled later would replay the entire historical backlog at once.
	maxID := last
	for _, e := range events {
		if e.CursorID > maxID {
			maxID = e.CursorID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务发现 finding 触发】\n发现: [%s/%s] %s",
			e.VulnClass, e.Severity, e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("finding 触发 · task#%d", e.TaskID), tr.FindingMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastFinding, strconv.FormatInt(maxID, 10))
}

// fireGoals fires on_goal_met triggers for met goals not yet in the fired set.
func (sc *Scheduler) fireGoals(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnGoalMet {
			want = append(want, tr)
		}
	}
	events, err := sc.pg.MetGoals()
	if err != nil || len(events) == 0 {
		return
	}
	// Mark goals as consumed whether or not a trigger is active, so enabling an
	// on_goal_met trigger later doesn't replay every already-met goal.
	fired := sc.firedGoalSet()
	liveIDs := make(map[int64]bool, len(events))
	changed := false
	for _, e := range events {
		liveIDs[e.NodeID] = true
		if fired[e.NodeID] {
			continue
		}
		fired[e.NodeID] = true
		changed = true
		if len(want) == 0 {
			continue
		}
		msgCtx := fmt.Sprintf("\n\n【本次由任务完成目标触发】\n达成目标: %s", e.Summary)
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("目标触发 · task#%d", e.TaskID), tr.GoalMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	if len(fired) > maxPersistedFiredGoals {
		// Compact stale entries from archived/deleted tasks while keeping every
		// currently live met goal plus the newest historical IDs up to the cap.
		stale := make([]int64, 0, len(fired))
		for id := range fired {
			if !liveIDs[id] {
				stale = append(stale, id)
			}
		}
		sort.Slice(stale, func(i, j int) bool { return stale[i] < stale[j] })
		drop := len(fired) - maxPersistedFiredGoals
		if drop > len(stale) {
			drop = len(stale)
		}
		for i := 0; i < drop; i++ {
			delete(fired, stale[i])
			changed = true
		}
	}
	if changed {
		sc.saveFiredGoalSet(fired)
	}
}

// fireTaskTimeouts fires on_task_timeout triggers for tasks that newly reached
// status='timeout' above the persisted watermark (task id → no double-fire).
func (sc *Scheduler) fireTaskTimeouts(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskTimeout {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTimeout), 10, 64)
	events, err := sc.pg.TimedOutTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务超时触发】"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("超时触发 · task#%d", e.TaskID), tr.TaskTimeoutMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTimeout, strconv.FormatInt(maxID, 10))
}

// fireTaskCreates fires on_task_create triggers for tasks newly created above the
// persisted watermark (task id → no double-fire across restarts).
func (sc *Scheduler) fireTaskCreates(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnTaskCreate {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastTaskCreate), 10, 64)
	events, err := sc.pg.NewTasksSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		msgCtx := "\n\n【本次由任务创建触发】"
		for _, tr := range want {
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("任务创建触发 · task#%d", e.TaskID), tr.TaskCreateMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastTaskCreate, strconv.FormatInt(maxID, 10))
}

// fireToolCalls fires on_tool_call triggers for tool calls (tool_result rows) above
// the persisted watermark whose tool name is in the trigger's selected set. The fire
// message carries the task id/desc/goal + tool name + (truncated) input & output.
func (sc *Scheduler) fireToolCalls(triggers []*db.AgentTrigger) {
	var want []*db.AgentTrigger
	for _, tr := range triggers {
		if tr.OnToolCall && len(tr.ToolNames) > 0 {
			want = append(want, tr)
		}
	}
	last, _ := strconv.ParseInt(sc.mustState(schedKeyLastToolCall), 10, 64)
	events, err := sc.pg.NewToolCallsSince(last)
	if err != nil || len(events) == 0 {
		return
	}
	// Advance the watermark even with no active trigger — see fireFindings.
	maxID := last
	for _, e := range events {
		if e.NodeID > maxID {
			maxID = e.NodeID
		}
		if len(want) == 0 {
			continue
		}
		if e.Tool == "report_finding" && (e.ToolIsErr || strings.HasPrefix(e.ToolOutput, agent.IdempotentFindingResultPrefix)) {
			continue
		}
		errTag := ""
		if e.ToolIsErr {
			errTag = "[error] "
		}
		msgCtx := fmt.Sprintf("\n\n【本次由工具调用触发】\n工具: %s\n入参: %s\n返回: %s%s",
			e.Tool, trunc(e.ToolInput, 1500), errTag, trunc(e.ToolOutput, 1500))
		for _, tr := range want {
			if !containsFold(tr.ToolNames, e.Tool) {
				continue
			}
			sc.s.StartTriggeredRun(tr.AgentKey, fmt.Sprintf("工具触发 · %s · task#%d", e.Tool, e.TaskID), tr.ToolCallMessage+msgCtx, e.TaskID, true, e.TaskDesc, e.TaskGoal)
		}
	}
	_ = sc.pg.SetSchedState(schedKeyLastToolCall, strconv.FormatInt(maxID, 10))
}

// containsFold reports whether name is in set (case-insensitive).
func containsFold(set []string, name string) bool {
	for _, s := range set {
		if strings.EqualFold(s, name) {
			return true
		}
	}
	return false
}

// trunc caps s to max runes, appending an ellipsis + original length when cut.
func trunc(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + fmt.Sprintf("…(已截断,共 %d 字)", len(r))
}

func (sc *Scheduler) mustState(key string) string {
	v, _ := sc.pg.GetSchedState(key)
	return v
}

func (sc *Scheduler) firedGoalSet() map[int64]bool {
	out := map[int64]bool{}
	raw := sc.mustState(schedKeyFiredGoals)
	if raw == "" {
		return out
	}
	var ids []int64
	if json.Unmarshal([]byte(raw), &ids) == nil {
		for _, id := range ids {
			out[id] = true
		}
	}
	return out
}

func (sc *Scheduler) saveFiredGoalSet(set map[int64]bool) {
	ids := make([]int64, 0, len(set))
	for id := range set {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	if len(ids) > maxPersistedFiredGoals {
		ids = ids[len(ids)-maxPersistedFiredGoals:]
	}
	b, _ := json.Marshal(ids)
	if err := sc.pg.SetSchedState(schedKeyFiredGoals, string(b)); err != nil {
		log.Printf("[scheduler] save fired goals failed: %v", err)
	}
}

func (sc *Scheduler) maybePruneOperationalLogs(ctx context.Context) {
	if sc == nil || sc.pg == nil {
		return
	}
	now := time.Now().UTC()
	if raw := sc.mustState(schedKeyLastLogPrune); raw != "" {
		if lastUnix, err := strconv.ParseInt(raw, 10, 64); err == nil && lastUnix > 0 {
			if now.Sub(time.Unix(lastUnix, 0)) < operationalPrunePeriod {
				return
			}
		}
	}
	if err := sc.pg.SetSchedState(schedKeyLastLogPrune, strconv.FormatInt(now.Unix(), 10)); err != nil {
		return
	}
	pruneCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	const batch = 2000
	logCutoff := now.AddDate(0, 0, -serverLogsKeepDays)
	var prunedLogs int64
	for range 10 {
		n, err := sc.pg.PruneOldLogs(pruneCtx, logCutoff, batch)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("[scheduler] prune server_logs failed: %v", err)
			}
			break
		}
		prunedLogs += n
		if n < batch {
			break
		}
	}
	kbCutoff := now.AddDate(0, 0, -kbRetrievalLogsKeepDays)
	var prunedKB int64
	for range 10 {
		n, err := sc.pg.PruneKBRetrievalLogs(pruneCtx, kbCutoff, batch)
		if err != nil {
			if ctx.Err() == nil {
				log.Printf("[scheduler] prune kb_retrieval_logs failed: %v", err)
			}
			break
		}
		prunedKB += n
		if n < batch {
			break
		}
	}
	if prunedLogs > 0 || prunedKB > 0 {
		log.Printf("[scheduler] 清理过期运维日志: server_logs=%d kb_retrieval_logs=%d", prunedLogs, prunedKB)
	}
}

// maybeGovernEvolution runs periodic soft-deprecation governance over the
// cross-task memory store so low-trust or repeatedly failing lessons retire
// automatically without manual intervention (retaining full rollback history).
func (sc *Scheduler) maybeGovernEvolution() {
	if sc == nil || sc.s == nil || sc.pg == nil {
		return
	}
	if sc.s.engine != nil && sc.s.engine.LLMOutageActive() {
		return
	}
	store := sc.s.evolutionStore()
	if store == nil {
		return
	}
	now := time.Now().UTC()
	if raw := sc.mustState(schedKeyLastEvoGovern); raw != "" {
		if lastUnix, err := strconv.ParseInt(raw, 10, 64); err == nil && lastUnix > 0 {
			if now.Sub(time.Unix(lastUnix, 0)) < evolutionGovernInterval {
				return
			}
		}
	}
	if err := sc.pg.SetSchedState(schedKeyLastEvoGovern, strconv.FormatInt(now.Unix(), 10)); err != nil {
		return
	}
	stats, err := store.GovernWithOptions(memory.GovernanceOptions{
		Project:            evolutionMemoryProject,
		MinTrust:           evolutionGovernMinTrust,
		MinFeedbackSamples: evolutionGovernMinFeedbackSamples,
		MaxFailureRate:     evolutionGovernMaxFailureRate,
		MaxAgeDays:         90,
		SoftDeprecate:      true,
	})
	if err != nil {
		log.Printf("[evolution] scheduled governance failed: %v", err)
		return
	}
	if stats.Deprecated > 0 || stats.Deduplicated > 0 {
		log.Printf("[evolution] 定时自洁治理完成: before=%d after=%d deprecated=%d deduplicated=%d",
			stats.Before, stats.After, stats.Deprecated, stats.Deduplicated)
	}
}

// maybeRunEvolutionAutomation triggers the Self-Evolution 2.0 autonomous cycle
// on the configured interval in a non-blocking goroutine so scheduler ticks
// never wait on LLM A/B evaluation or tournament calls.
func (sc *Scheduler) maybeRunEvolutionAutomation(ctx context.Context) {
	if sc == nil || sc.s == nil || sc.pg == nil {
		return
	}
	if sc.s.engine != nil && sc.s.engine.LLMOutageActive() {
		return
	}
	if rtCfg, rerr := sc.s.loadAgentRuntime(); rerr == nil && rtCfg.LeanMode {
		return
	}
	st := sc.s.evolutionState()
	if st == nil || st.autoRunning.Load() {
		return
	}
	cfg := sc.s.getEvolutionAutomationConfig()
	if !cfg.Enabled {
		return
	}
	interval := time.Duration(cfg.CycleIntervalMinutes) * time.Minute
	now := time.Now().UTC()
	if raw := sc.mustState(schedKeyLastEvoAuto); raw != "" {
		if lastUnix, err := strconv.ParseInt(raw, 10, 64); err == nil && lastUnix > 0 {
			if now.Sub(time.Unix(lastUnix, 0)) < interval {
				return
			}
		}
	}
	if err := sc.pg.SetSchedState(schedKeyLastEvoAuto, strconv.FormatInt(now.Unix(), 10)); err != nil {
		return
	}
	go func() {
		runCtx, cancel := context.WithTimeout(ctx, 10*time.Minute)
		defer cancel()
		if _, err := sc.s.runEvolutionAutomationCycle(runCtx, false); err != nil && !strings.Contains(err.Error(), "already running") {
			log.Printf("[evolution-auto] scheduled cycle failed: %v", err)
		}
	}()
}
