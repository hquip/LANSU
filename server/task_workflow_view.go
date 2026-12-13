package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"lansu/agent"
	"lansu/db"
)

func (s *Server) taskWorkflowView(ctx context.Context, row *db.AgentTaskRun, task *Task) (map[string]any, error) {
	return s.buildTaskWorkflowView(ctx, row, task, false)
}

func (s *Server) taskWorkflowStatusView(ctx context.Context, row *db.AgentTaskRun, task *Task) (map[string]any, error) {
	return s.buildTaskWorkflowView(ctx, row, task, true)
}

func (s *Server) buildTaskWorkflowView(ctx context.Context, row *db.AgentTaskRun, task *Task, statusOnly bool) (map[string]any, error) {
	steps, err := s.m.pg.TaskSteps(ctx, row.TaskID)
	if err != nil {
		return nil, err
	}
	analyses := []map[string]any{}
	if jobs, e := s.m.pg.ListAgentDelegations(row.ConversationID); e == nil {
		for _, job := range jobs {
			if job.AnalysisTaskID != nil && *job.AnalysisTaskID == row.TaskID && (job.AgentKey == "js_analyst" || job.AgentKey == "component_analyst") {
				receipts, e := s.m.pg.AnalysisReceipts(ctx, job.ID)
				if e != nil {
					return nil, e
				}
				analyses = append(analyses, map[string]any{"id": job.ID, "agent": job.AgentKey, "state": job.State, "auto_collected": job.Delivered, "executor_collected": job.ExecutorCollected, "requested_by_intent_id": job.RequestedByIntentID, "recipients": receipts})
			}
		}
	}
	items := []map[string]any{}
	ready := []int64{}
	active := 0
	fault := s.workflowBlocked.Load()
	s.workflowRunsMu.Lock()
	stopping := map[int64]bool{}
	running := map[int64]bool{}
	for _, step := range steps {
		if run := s.workflowRuns[step.ID]; run != nil {
			stopping[step.ID] = run.stopping
			running[step.ID] = true
		}
	}
	s.workflowRunsMu.Unlock()
	var statusTiming map[int64]map[string]any
	if statusOnly {
		statusTiming = s.workflowStatusTimings(ctx, steps)
	}
	for _, step := range steps {
		item := map[string]any{"id": step.ID, "kind": step.Kind, "resource_id": step.ResourceID, "state": step.State, "conversation_id": step.ConversationID, "requested_by_intent_id": step.RequestedByIntentID, "depends_on": step.DependsOn, "auto_collected": step.AutoCollected, "executor_collected": step.ExecutorCollected, "retry_of": step.RetryOf, "input_evidence_version": step.InputEvidenceVersion, "input_verification_version": step.InputVerificationVersion, "created_at": step.CreatedAt, "started_at": step.StartedAt, "finished_at": step.FinishedAt}
		var result struct {
			Reason string `json:"reason"`
		}
		_ = json.Unmarshal(step.Result, &result)
		item["reason"] = result.Reason
		if statusOnly {
			item["timing"] = statusTiming[step.ID]
		} else {
			item["timing"] = s.taskStepTiming(ctx, &step)
		}
		item["can_cancel"] = step.State == "queued" || step.State == "running"
		item["can_retry"] = step.State == "blocked" || step.State == "failed" || step.State == "interrupted" || step.State == "cancelled"
		if step.State == "running" && stopping[step.ID] {
			item["state"] = "stopping"
			item["can_cancel"] = false
		}
		if fault != nil {
			item["can_retry"] = false
			if step.State == "running" && !running[step.ID] {
				item["state"] = "state_unconfirmed"
				item["can_cancel"] = false
			}
		}
		if step.Kind == "reproduce" && (task.lifecycleSnapshot().Paused || isTerminalStatus(task.lifecycleSnapshot().Status)) {
			item["can_retry"] = false
		}
		items = append(items, item)
		if step.State == "queued" || step.State == "running" {
			active++
		} else if !step.AutoCollected {
			ready = append(ready, step.ID)
		}
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT f.id,COALESCE(f.name,''),f.verification_state,f.verification_version,COALESCE(f.report,''),f.evidence_version,f.report_evidence_version,COALESCE(q.state,'') FROM findings f LEFT JOIN finding_review_queue q ON q.finding_id=f.id AND q.version=f.verification_version WHERE f.task_id=$1 ORDER BY f.id`, row.TaskID)
	if err != nil {
		return nil, err
	}
	fastTrack := s.isFlagFastTrackTask(row.TaskID, task.Description, task.Goal)
	findings := []map[string]any{}
	actions := []map[string]any{}
	pendingReviews := 0
	for rows.Next() {
		var id, version, evidence, reportVersion int64
		var name, state, report, review string
		if err = rows.Scan(&id, &name, &state, &version, &report, &evidence, &reportVersion, &review); err != nil {
			rows.Close()
			return nil, err
		}
		findings = append(findings, map[string]any{"finding_id": id, "name": name, "state": state, "version": version, "review_state": review, "report_current": report != "" && evidence == reportVersion})
		if review == "pending" || review == "starting" || review == "running" {
			pendingReviews++
		}
		if !fastTrack && row.WorkflowEnabled && state == "confirmed" && (report == "" || evidence != reportVersion) {
			exists := false
			for _, step := range steps {
				if step.Kind == "report" && step.ResourceID == id && (step.State == "queued" || step.State == "running") {
					exists = true
				}
			}
			if !exists {
				actions = append(actions, map[string]any{"tool": "start_agent_task_step", "task_id": fmt.Sprint(row.TaskID), "kind": "report", "finding_id": id, "reason": "已独立确认，尚无当前证据版本的报告"})
			}
		}
	}
	rows.Close()
	auth, err := s.m.pg.ListAuthRequests(ctx, row.TaskID, 0, false)
	if err != nil {
		return nil, err
	}
	retrows, e := s.m.pg.QueryContext(ctx, `SELECT r.id,r.finding_id,r.conversation_id,r.purpose,r.status,r.verdict FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE f.task_id=$1 ORDER BY r.id DESC LIMIT 30`, row.TaskID)
	if e != nil {
		return nil, e
	}
	retests := []map[string]any{}
	for retrows.Next() {
		var id, fid int64
		var conv *int64
		var purpose, status, verdict string
		if e = retrows.Scan(&id, &fid, &conv, &purpose, &status, &verdict); e != nil {
			retrows.Close()
			return nil, e
		}
		retests = append(retests, map[string]any{"id": id, "finding_id": fid, "conversation_id": conv, "purpose": purpose, "status": status, "verdict": verdict})
	}
	retrows.Close()
	if len(ready) > 0 {
		actions = append([]map[string]any{{"tool": "get_agent_task_step", "task_id": fmt.Sprint(row.TaskID), "step_id": ready[0], "ready_step_ids": ready, "reason": "先逐条收取已结束流程，失败也需要说明"}}, actions...)
	}
	state := task.lifecycleSnapshot()
	if !fastTrack && (state.Paused || isTerminalStatus(state.Status)) && row.ReviewVerdict == "pending" && pendingReviews == 0 && active == 0 {
		actions = append(actions, map[string]any{"tool": "request_agent_task_review", "task_id": fmt.Sprint(row.TaskID), "reason": "执行已停止，需独立验收原目标；结束不等于通过"})
	}
	view := map[string]any{"enabled": row.WorkflowEnabled, "steps": items, "analyses": analyses, "ready_step_ids": ready, "active_steps": active, "findings": findings, "pending_evidence_reviews": pendingReviews, "auth_waiting": len(auth), "task_review": row.ReviewVerdict, "next_actions": actions, "stage_contract": "资产/JS/组件 -> 渗透执行 -> 独立主动复现 -> 结构化证据 -> 独立复核 -> 报告/任务验收 -> 交付；修复后复测按当前授权发起，不强制每个目标使用全部角色。"}
	if row.WorkflowEnabled {
		view["preflight_running"] = s.workflowProbeRunning.Load()
		if fault != nil {
			view["queue_blocked_reason"] = fault.Reason
			view["queue_fault"] = fault
		}
		view["retests"] = retests
		view["capabilities"] = s.taskWorkflowCapabilities()
		if statusOnly {
			view["summary_available"] = true
		} else {
			summary, e := s.writeTaskSummary(ctx, row, task, view)
			if e != nil {
				return nil, e
			}
			view["summary"] = summary
		}
	}
	return view, nil
}

func (s *Server) workflowStatusTimings(ctx context.Context, steps []db.TaskStep) map[int64]map[string]any {
	type timing struct {
		first  *time.Time
		toolMS *float64
	}
	conversations := make(map[int64]timing)
	ids := make([]int64, 0, len(steps))
	for _, step := range steps {
		if step.ConversationID == nil || step.StartedAt == nil {
			continue
		}
		id := *step.ConversationID
		if _, exists := conversations[id]; !exists {
			ids = append(ids, id)
			conversations[id] = timing{}
		}
	}
	if len(ids) != 0 {
		rows, err := s.m.pg.QueryContext(ctx, `WITH events AS (
		  SELECT conversation_id, tool_use_id, kind, created_at, is_error
		  FROM conversation_activities WHERE conversation_id = ANY($1::bigint[])
		), first_replies AS (
		  SELECT conversation_id, min(created_at) FILTER (WHERE NOT is_error AND kind IN ('thinking','text','tool_use')) first_reply
		  FROM events GROUP BY conversation_id
		), calls AS (
		  SELECT conversation_id, tool_use_id, min(created_at) FILTER (WHERE kind='tool_use') started,
		    min(created_at) FILTER (WHERE kind='tool_result') ended
		  FROM events WHERE tool_use_id<>'' GROUP BY conversation_id, tool_use_id
		), tool_time AS (
		  SELECT conversation_id, sum(GREATEST(0,extract(epoch FROM ended-started)*1000)) total
		  FROM calls WHERE started IS NOT NULL AND ended IS NOT NULL GROUP BY conversation_id
		)
		SELECT f.conversation_id, f.first_reply, t.total FROM first_replies f LEFT JOIN tool_time t USING(conversation_id)`, ids)
		if err == nil {
			defer rows.Close()
			for rows.Next() {
				var id int64
				var value timing
				if rows.Scan(&id, &value.first, &value.toolMS) == nil {
					conversations[id] = value
				}
			}
		}
	}
	now := time.Now()
	result := make(map[int64]map[string]any, len(steps))
	for _, step := range steps {
		var value timing
		if step.ConversationID != nil {
			value = conversations[*step.ConversationID]
		}
		result[step.ID] = workflowStepTiming(&step, now, value.first, value.toolMS)
	}
	return result
}

func (s *Server) workflowStopCheck(frame *delegationContext) ([]string, error) {
	var id int64
	err := s.m.pg.QueryRow(`SELECT id FROM agent_task_steps WHERE controller_conversation_id=$1 AND root_run_id=$2 AND NOT auto_collected ORDER BY id LIMIT 1`, frame.ConversationID, frame.RunID).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return []string{fmt.Sprintf("流程 #%d 尚未收取。用 get_agent_task 查看同任务workflow，再 get_agent_task_step 读全结果；排队、失败或受阻不代表任务完成。", id)}, nil
}

func (s *Server) cancelWorkflowSteps(controller int64, runID string) {
	s.stopRunningWorkflowSteps(controller, runID)
	s.workflowMu.Lock()
	defer s.workflowMu.Unlock()
	// Catch a step that was being claimed during the first cancellation pass.
	s.stopRunningWorkflowSteps(controller, runID)
	if s.m == nil || s.m.pg == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	var err error
	if strings.TrimSpace(runID) == "" {
		_, err = s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET state='cancelled',
			result='{"reason":"总控已停止，排队中的步骤已取消"}',finished_at=now(),updated_at=now()
			WHERE controller_conversation_id=$1 AND state='queued'`, controller)
	} else {
		_, err = s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET state='cancelled',
			result='{"reason":"总控已停止，排队中的步骤已取消"}',finished_at=now(),updated_at=now()
			WHERE controller_conversation_id=$1 AND root_run_id=$2 AND state='queued'`, controller, runID)
	}
	if err != nil {
		s.blockWorkflowQueueForCancel("部分停止请求无法确认，流程队列已暂停", controller, runID)
		log.Printf("[workflow] stop could not be recorded: %v", err)
	}
}

func (s *Server) stopRunningWorkflowSteps(controller int64, runID string) {
	s.workflowRunsMu.Lock()
	defer s.workflowRunsMu.Unlock()
	allRuns := strings.TrimSpace(runID) == ""
	for _, run := range s.workflowRuns {
		if run.step.ControllerID == controller && (allRuns || run.step.RootRunID == runID) {
			run.stop(agent.AbortChatStoppedByUser)
		}
	}
}

func (s *Server) workflowStepSignals(ctx context.Context, taskID int64) (string, error) {
	var hash string
	err := s.m.pg.QueryRowContext(ctx, `SELECT md5(COALESCE(string_agg(id::text||':'||state||':'||auto_collected::text||':'||executor_collected::text||':'||extract(epoch FROM updated_at)::text,',' ORDER BY id),'')) FROM agent_task_steps WHERE task_id=$1`, taskID).Scan(&hash)
	return hash, err
}

func (s *Server) findingWorkflowSignal(ctx context.Context, taskID int64) (string, error) {
	var hash string
	err := s.m.pg.QueryRowContext(ctx, `SELECT md5(COALESCE((SELECT string_agg(f.id::text||':'||f.status||':'||f.verification_state||':'||f.verification_version::text||':'||f.evidence_version::text||':'||f.report_evidence_version::text||':'||COALESCE(q.state,''),',' ORDER BY f.id) FROM findings f LEFT JOIN finding_review_queue q ON q.finding_id=f.id AND q.version=f.verification_version WHERE f.task_id=$1),'')||COALESCE((SELECT string_agg(r.id::text||':'||r.status||':'||r.verdict,',' ORDER BY r.id) FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE f.task_id=$1),''))`, taskID).Scan(&hash)
	return hash, err
}

func (s *Server) seedTaskWorkflowTools() error {
	ownerSchema, _ := json.Marshal(map[string]any{"type": "string", "enum": []string{"executor", "controller"}, "description": "目标归属。总控独立验收及最终accepted不写入执行目标图；批量goals条目也支持owner字段"})
	if err := s.m.pg.EnsureToolParameter("set_goals", "owner", ownerSchema); err != nil {
		return err
	}
	for _, tool := range s.taskWorkflowTools() {
		bindings := json.RawMessage(`["auto","claude_sdk"]`)
		if tool.Spec().Name == "request_task_step" || tool.Spec().Name == "get_requested_task_step" {
			bindings = json.RawMessage(`["worker","pentest"]`)
		}
		schema, _ := json.Marshal(tool.Spec().Parameters)
		if err := s.m.pg.SeedTool(tool.Spec().Name, tool.Spec().Description, schema, bindings); err != nil {
			return err
		}
	}
	return nil
}
