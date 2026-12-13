package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	actool "xbai/tool"
)

type controllerTaskSignal struct {
	TaskID           string  `json:"task_id"`
	Status           string  `json:"status"`
	Paused           bool    `json:"paused"`
	PlannerRunning   bool    `json:"planner_running"`
	RunningWorkers   int     `json:"running_workers"`
	Traffic          int     `json:"traffic_count"`
	ResearchCount    int64   `json:"research_count"`
	ResearchRevision int64   `json:"research_revision"`
	ResearchLastID   int64   `json:"research_last_id"`
	IntentCount      int64   `json:"intent_count"`
	IntentRevision   int64   `json:"intent_revision"`
	IntentLastID     int64   `json:"intent_last_id"`
	ResultSeq        int64   `json:"result_seq"`
	ErrorSeq         int64   `json:"error_seq"`
	FeedbackRevision string  `json:"feedback_revision"`
	WorkflowRevision string  `json:"workflow_revision"`
	FindingRevision  string  `json:"finding_revision"`
	AuthIDs          []int64 `json:"pending_auth_ids"`
	IdentityRevision string  `json:"identity_revision"`
	Review           string  `json:"review_verdict"`
}

type controllerDelegationSignal struct {
	PendingRecipients int    `json:"pending_recipients"`
	ID                int64  `json:"delegation_id"`
	AgentKey          string `json:"agent_key"`
	State             string `json:"state"`
	TaskID            *int64 `json:"analysis_task_id,omitempty"`
	AutoCollected     bool   `json:"auto_collected"`
	ExecutorCollected bool   `json:"executor_collected"`
}

type controllerUpdateSnapshot struct {
	Tasks        []controllerTaskSignal       `json:"tasks"`
	Delegations  []controllerDelegationSignal `json:"delegations"`
	ReadyStepIDs []int64                      `json:"ready_step_ids"`
}

func (v controllerUpdateSnapshot) cursor() string {
	// Exclude transient PlannerRunning / RunningWorkers jitter from the cursor
	// hash so wait_agent_updates does not wake Auto 6-10 times per task cycle
	// on idle planner/worker slot flips with zero durable state change.
	stable := v
	if len(v.Tasks) > 0 {
		stable.Tasks = make([]controllerTaskSignal, len(v.Tasks))
		copy(stable.Tasks, v.Tasks)
		for i := range stable.Tasks {
			stable.Tasks[i].PlannerRunning = false
			stable.Tasks[i].RunningWorkers = 0
		}
	}
	body, _ := json.Marshal(stable)
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:])
}

func (v controllerUpdateSnapshot) readyResults() []int64 {
	ids := []int64{}
	for _, job := range v.Delegations {
		if !job.AutoCollected && job.State != "running" && job.State != "queued" {
			ids = append(ids, job.ID)
		}
	}
	return ids
}

// This snapshot deliberately excludes instructions, outputs, thinking, and
// activity text. Waiting reads small indexes, not repeatedly growing traces.
func (s *Server) controllerUpdateSnapshot(ctx context.Context, conversationID int64, taskIDs []string) (controllerUpdateSnapshot, error) {
	s.reconcilePendingDelegationFinishes(ctx)
	result := controllerUpdateSnapshot{Tasks: []controllerTaskSignal{}, Delegations: []controllerDelegationSignal{}}
	for _, id := range taskIDs {
		numericID, err := strconv.ParseInt(id, 10, 64)
		if err != nil || numericID <= 0 {
			return result, errors.New("invalid task ID")
		}
		row, err := s.m.pg.AgentTaskRun(numericID)
		if err != nil || row == nil || row.ConversationID != conversationID {
			return result, errors.New("task is not owned by this controller")
		}
		task := s.m.ResolveTask(id)
		if task == nil {
			return result, errors.New("task unavailable")
		}
		state := task.lifecycleSnapshot()
		signal := controllerTaskSignal{TaskID: id, Status: s.resolvedTaskStatus(task), Paused: state.Paused, Review: row.ReviewVerdict, AuthIDs: []int64{}}
		if s.engine != nil {
			signal.PlannerRunning = s.engine.PlannerRunning(id)
			signal.RunningWorkers = s.engine.RunningWorkers(id)
		}
		signal.Traffic, err = s.agentTaskTrafficCount(row.TaskID)
		if err != nil {
			return result, err
		}
		if err = s.m.pg.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(version),0),COALESCE(max(id),0) FROM research_items WHERE task_id=$1`, row.TaskID).Scan(&signal.ResearchCount, &signal.ResearchRevision, &signal.ResearchLastID); err != nil {
			return result, err
		}
		if err = s.m.pg.QueryRowContext(ctx, `SELECT count(*),COALESCE(sum(content_version),0),COALESCE(max(id),0) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent'`, task.ExpID).Scan(&signal.IntentCount, &signal.IntentRevision, &signal.IntentLastID); err != nil {
			return result, err
		}
		if err = s.m.pg.QueryRowContext(ctx, `SELECT COALESCE(max(id) FILTER(WHERE kind='result' OR (kind='tool_result' AND tool IN('record_fact','report_finding','research_save_feature','research_save_case','save_investigation_progress'))),0),COALESCE(max(id) FILTER(WHERE is_error),0) FROM activity WHERE exploration_id=$1`, task.ExpID).Scan(&signal.ResultSeq, &signal.ErrorSeq); err != nil {
			return result, err
		}
		if err = s.m.pg.QueryRowContext(ctx, `SELECT md5(COALESCE(string_agg(id::text||':'||state||':'||extract(epoch from updated_at)::text,',' ORDER BY id),'')) FROM agent_task_feedback WHERE task_id=$1`, row.TaskID).Scan(&signal.FeedbackRevision); err != nil {
			return result, err
		}
		requests, err := s.m.pg.ListAuthRequests(ctx, row.TaskID, 0, false)
		if err != nil {
			return result, err
		}
		for _, request := range requests {
			signal.AuthIDs = append(signal.AuthIDs, request.ID)
		}
		if err = s.m.pg.QueryRowContext(ctx, `SELECT md5(COALESCE(string_agg(id||':'||version::text||':'||COALESCE(metadata->>'state',''),',' ORDER BY id),'')) FROM task_auth_profiles WHERE task_id=$1`, row.TaskID).Scan(&signal.IdentityRevision); err != nil {
			return result, err
		}
		result.Tasks = append(result.Tasks, signal)
		workflowHash, e := s.workflowStepSignals(ctx, row.TaskID)
		if e != nil {
			return result, e
		}
		findingHash, e := s.findingWorkflowSignal(ctx, row.TaskID)
		if e != nil {
			return result, e
		}
		result.Tasks[len(result.Tasks)-1].WorkflowRevision = workflowHash
		result.Tasks[len(result.Tasks)-1].FindingRevision = findingHash
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id,agent_key,state,analysis_task_id,delivered,executor_collected,(SELECT count(*) FROM analysis_recipients a WHERE a.delegation_id=d.id AND NOT a.collected) FROM agent_delegations d WHERE (parent_conversation_id=$1 OR root_conversation_id=$1) AND (NOT delivered OR (requested_by_intent_id IS NOT NULL AND NOT executor_collected AND EXISTS(SELECT 1 FROM exploration_nodes n WHERE n.id=d.requested_by_intent_id AND n.state='running')) OR EXISTS(SELECT 1 FROM analysis_recipients a JOIN exploration_nodes n ON n.id=a.intent_id WHERE a.delegation_id=d.id AND NOT a.collected AND n.state='running')) ORDER BY id`, conversationID)
	if err != nil {
		return result, err
	}
	defer rows.Close()
	for rows.Next() {
		var signal controllerDelegationSignal
		if err = rows.Scan(&signal.ID, &signal.AgentKey, &signal.State, &signal.TaskID, &signal.AutoCollected, &signal.ExecutorCollected, &signal.PendingRecipients); err != nil {
			return result, err
		}
		result.Delegations = append(result.Delegations, signal)
	}
	if err = rows.Err(); err != nil {
		return result, err
	}
	rows.Close()
	steps, err := s.m.pg.QueryContext(ctx, `SELECT id FROM agent_task_steps WHERE controller_conversation_id=$1 AND NOT auto_collected AND state NOT IN('queued','running') ORDER BY id`, conversationID)
	if err != nil {
		return result, err
	}
	defer steps.Close()
	result.ReadyStepIDs = []int64{}
	for steps.Next() {
		var id int64
		if err = steps.Scan(&id); err != nil {
			return result, err
		}
		result.ReadyStepIDs = append(result.ReadyStepIDs, id)
	}
	return result, steps.Err()
}

const (
	maxControllerWaitSeconds     = 120
	defaultControllerWaitSeconds = 90
	defaultDelegationWaitSeconds = 60
)

// A supplied cursor has precedence: already-seen ready results should not cause
// a hot loop. A legacy first wait still wakes immediately for uncollected work.
func (s *Server) waitControllerUpdates(ctx context.Context, conversationID int64, taskIDs []string, cursor string, wait time.Duration, initialImmediate bool) (controllerUpdateSnapshot, bool, error) {
	initial, err := s.controllerUpdateSnapshot(ctx, conversationID, taskIDs)
	if err != nil {
		return initial, false, err
	}
	baseline := initial.cursor()
	if cursor != "" && cursor != baseline || cursor == "" && (initialImmediate || len(initial.readyResults()) > 0 || len(initial.ReadyStepIDs) > 0) || wait <= 0 {
		return initial, cursor == "" || cursor != baseline, nil
	}
	for _, task := range initial.Tasks {
		if cursor == "" && (task.Paused || isTerminalStatus(task.Status) || len(task.AuthIDs) > 0) {
			return initial, true, nil
		}
	}
	started := time.Now()
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	pollStep := 500 * time.Millisecond
	tick := time.NewTimer(pollStep)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return initial, false, ctx.Err()
		case <-deadline.C:
			return initial, false, nil
		case <-tick.C:
			current, err := s.controllerUpdateSnapshot(ctx, conversationID, taskIDs)
			if err != nil {
				return current, false, err
			}
			if current.cursor() != baseline {
				return current, true, nil
			}
			if time.Since(started) >= 5*time.Second {
				pollStep = 1500 * time.Millisecond
			}
			tick.Reset(pollStep)
		}
	}
}

func (s *Server) waitAgentUpdatesTool() actool.Tool {
	return roTool("wait_agent_updates", "总控优先处理已完成交付，否则等待变化（默认90秒，最多120秒；有进展立即提前返回）。默认每次返回一页待收取结果到delivery，读全才确认收取；连续调用会自动续读，不会只等待。collect_ready=false可仅观察。任务详情变化再get_agent_task；不会启动、停止或重派任务。", objSchema(map[string]any{
		"task_ids":      map[string]any{"type": "array", "maxItems": 8, "items": strParam("当前总控拥有的任务ID")},
		"cursor":        map[string]any{"type": "string", "maxLength": 64},
		"wait_seconds":  map[string]any{"type": "integer", "minimum": 0, "maximum": maxControllerWaitSeconds, "default": defaultControllerWaitSeconds},
		"collect_ready": map[string]any{"type": "boolean", "default": true, "description": "优先返回一页已完成交付，读全才记回执；false仅观察"},
	}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var args struct {
			TaskIDs []string `json:"task_ids"`
			Cursor  string   `json:"cursor"`
			Wait    *int     `json:"wait_seconds"`
			Collect *bool    `json:"collect_ready"`
		}
		if json.Unmarshal(raw, &args) != nil || len(args.TaskIDs) > 8 || len(args.Cursor) > 64 || args.Wait != nil && (*args.Wait < 0 || *args.Wait > maxControllerWaitSeconds) {
			return actool.Errorf("等待参数无效"), nil
		}
		caller, frame, err := s.delegationCaller(ctx)
		if err != nil || frame.Depth != 0 {
			return actool.Errorf("变化等待入口仅供获准的总控使用"), nil
		}
		unique := map[string]bool{}
		ids := []string{}
		for _, id := range args.TaskIDs {
			id = strings.TrimSpace(id)
			if !unique[id] {
				unique[id] = true
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		seconds := defaultControllerWaitSeconds
		if args.Wait != nil {
			seconds = *args.Wait
		}
		waitStarted := time.Now()
		var delivery map[string]any
		var snapshot controllerUpdateSnapshot
		changed := false
		if args.Collect == nil || *args.Collect {
			snapshot, err = s.controllerUpdateSnapshot(ctx, caller.ID, ids)
			if err == nil {
				delivery, err = s.collectReadyControllerDelivery(ctx, caller.ID, snapshot)
			}
			if err != nil {
				return actool.Errorf("读取已完成交付失败；未确认收取"), nil
			}
		}
		if delivery == nil {
			snapshot, changed, err = s.waitControllerUpdates(ctx, caller.ID, ids, args.Cursor, time.Duration(seconds)*time.Second, false)
		} else {
			snapshot, err = s.controllerUpdateSnapshot(ctx, caller.ID, ids)
			changed = true
		}
		if err == nil && delivery == nil && (args.Collect == nil || *args.Collect) {
			delivery, err = s.collectReadyControllerDelivery(ctx, caller.ID, snapshot)
			if err == nil && delivery != nil {
				snapshot, err = s.controllerUpdateSnapshot(ctx, caller.ID, ids)
				changed = true
			}
		}
		if err != nil {
			if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
				return actool.Errorf("等待已取消"), nil
			}
			return actool.Errorf("读取当前总控的变化失败；请核对任务归属"), nil
		}
		waitedSeconds := int(time.Since(waitStarted) / time.Second)
		response := map[string]any{
			"changed":          changed,
			"cursor":           snapshot.cursor(),
			"waited_seconds":   waitedSeconds,
			"server_time":      time.Now().Format(time.RFC3339),
			"ready_result_ids": snapshot.readyResults(),
			"ready_step_ids":   snapshot.ReadyStepIDs,
			"timed_out":        !changed && seconds > 0,
			"next":             "优先用get_agent_task_step收取ready_step_ids，再收取普通委派ready_result_ids；复现/独立复核/报告变化后get_agent_task查看workflow和next_actions，无变化继续携带cursor等待。",
		}
		if delivery != nil {
			response["delivery"] = delivery
			response["wait_skipped"] = true
			response["next"] = "先处理delivery中的实际交付。本次已返回一页，后续wait_agent_updates会继续推进未读交付；complete=true才确认收取。根据工作包安排后续分析和反馈。"
		}
		if changed {
			response["tasks"] = snapshot.Tasks
			response["delegations"] = snapshot.Delegations
			response["analysis_actions"] = s.controllerAnalysisActions(ctx, snapshot)
			response["next_actions"] = s.controllerCompletionActions(ctx, snapshot)
		} else if active := activeTaskExecutionSummary(snapshot.Tasks); len(active) > 0 {
			response["active_tasks"] = active
		}
		return jsonResult(response)
	})
}

func activeTaskExecutionSummary(tasks []controllerTaskSignal) []map[string]any {
	var out []map[string]any
	for _, t := range tasks {
		if t.PlannerRunning || t.RunningWorkers > 0 {
			out = append(out, map[string]any{
				"task_id":         t.TaskID,
				"status":          t.Status,
				"planner_running": t.PlannerRunning,
				"running_workers": t.RunningWorkers,
			})
		}
	}
	return out
}
