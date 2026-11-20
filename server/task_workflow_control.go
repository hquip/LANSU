package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"lansu/agent"
	"lansu/db"
	actool "xbai/tool"
)

func (s *Server) controlTaskStep(ctx context.Context, taskID, stepID int64, action, key string) (*db.TaskStep, error) {
	if action == "cancel" {
		if step := s.stopRunningWorkflowStep(taskID, stepID); step != nil {
			return step, nil
		}
	}
	row, err := s.m.pg.AgentTaskRun(taskID)
	task := s.m.ResolveTask(strconv.FormatInt(taskID, 10))
	if err != nil || row == nil || task == nil || !row.WorkflowEnabled {
		return nil, errors.New("此任务未启用流程控制，原权限保持不变")
	}
	step, err := s.m.pg.TaskStep(ctx, stepID)
	if err != nil || step == nil || step.TaskID != taskID || step.ControllerID != row.ConversationID {
		return nil, errors.New("流程不属于当前任务")
	}
	if action == "cancel" {
		if err := s.requestWorkflowStepStop(ctx, step); err != nil {
			return nil, err
		}
		return s.m.pg.TaskStep(ctx, step.ID)
	}
	if action != "retry" || strings.TrimSpace(key) == "" || len(key) > 120 {
		return nil, errors.New("重试需要稳定 request_key")
	}
	if blocked := s.workflowBlockedReason(); blocked != "" {
		return nil, errors.New(blocked)
	}
	if step.State == "queued" || step.State == "running" || step.State == "completed" {
		return nil, errors.New("仅失败、受阻、中断或取消的步骤可以重试")
	}
	deps := append([]int64{}, step.DependsOn...)
	for i, dep := range deps {
		err = s.m.pg.QueryRowContext(ctx, `WITH RECURSIVE lineage AS (
		 SELECT id,state FROM agent_task_steps WHERE id=$1 AND task_id=$2
		 UNION ALL SELECT s.id,s.state FROM agent_task_steps s JOIN lineage l ON s.retry_of=l.id WHERE s.task_id=$2
		) SELECT id FROM lineage WHERE state='completed' ORDER BY id DESC LIMIT 1`, dep, taskID).Scan(&deps[i])
		if errors.Is(err, sql.ErrNoRows) {
			return nil, fmt.Errorf("先完成前置步骤 #%d 或其重试轮次，再重试当前步骤", dep)
		}
		if err != nil {
			return nil, err
		}
	}
	owner, err := s.m.pg.GetConversation(row.ConversationID)
	if err != nil || owner == nil {
		return nil, errors.New("主控会话不可用")
	}
	ctx = context.WithValue(ctx, delegationContextKey{}, &delegationContext{ConversationID: owner.ID, RootID: owner.ID, RunID: row.RootRunID, RunContext: s.ctx, Ancestors: []string{owner.AgentKey}})
	return s.createTaskStep(ctx, row, task, taskStepArgs{Kind: step.Kind, FindingID: step.ResourceID, Notes: step.Notes, RequestKey: key, DependsOn: deps, RetryOf: &step.ID}, step.RequestedByIntentID)
}

func (s *Server) stopRunningWorkflowStep(taskID, stepID int64) *db.TaskStep {
	s.workflowRunsMu.Lock()
	defer s.workflowRunsMu.Unlock()
	run := s.workflowRuns[stepID]
	if run == nil || run.step.TaskID != taskID {
		return nil
	}
	run.stop(agent.AbortChatStoppedByUser)
	step := run.step
	return &step
}

func (s *Server) requestWorkflowStepStop(ctx context.Context, step *db.TaskStep) error {
	if s.stopRunningWorkflowStep(step.TaskID, step.ID) != nil {
		return nil
	}
	s.workflowMu.Lock()
	defer s.workflowMu.Unlock()
	// The queue lock prevents a queued step from being claimed while it is
	// being settled. Re-check the run map after acquiring it.
	if s.stopRunningWorkflowStep(step.TaskID, step.ID) != nil {
		return nil
	}
	// Queued steps can be confirmed immediately because the same lock guards pickup.
	_, err := s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET state='cancelled',
		result='{"reason":"排队中的步骤已取消"}',finished_at=now(),updated_at=now()
		WHERE id=$1 AND state='queued'`, step.ID)
	if err != nil {
		s.blockWorkflowQueue("排队步骤的停止状态未能写入数据库，流程队列已暂停", step.TaskID, step.ID)
	}
	return err
}

func (run *workflowStepRun) stop(cause error) {
	if run.finishing {
		return
	}
	run.stopping = true
	run.cancel(cause)
}

func (s *Server) controlTaskStepTool() actool.Tool {
	return wrTool("control_agent_task_step", "总控取消当前任务的排队/执行步骤，或显式重试失败/受阻/中断步骤。重试创建关联的新轮次，保留原记录，不能恢复暂停的主任务。失败前置需先处理；沿用request_key防止重复重试。", objSchema(map[string]any{"task_id": strParam("本总控拥有的任务ID"), "step_id": map[string]any{"type": "integer", "minimum": 1}, "action": map[string]any{"type": "string", "enum": []string{"retry", "cancel"}}, "request_key": strParam("重试必填的稳定标识")}, "task_id", "step_id", "action"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var req struct {
			TaskID     string `json:"task_id"`
			StepID     int64  `json:"step_id"`
			Action     string `json:"action"`
			RequestKey string `json:"request_key"`
		}
		if json.Unmarshal(raw, &req) != nil {
			return actool.Errorf("流程控制参数无效"), nil
		}
		row, _, err := s.ownedAgentTask(ctx, req.TaskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		step, err := s.controlTaskStep(ctx, row.TaskID, req.StepID, req.Action, req.RequestKey)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		return jsonResult(map[string]any{"step": step, "original_task_resumed": false})
	})
}

func (s *Server) taskStepTiming(ctx context.Context, step *db.TaskStep) map[string]any {
	now := time.Now()
	var first *time.Time
	var toolMS *float64
	if step.ConversationID != nil && step.StartedAt != nil {
		err := s.m.pg.QueryRowContext(ctx, `WITH calls AS (
		 SELECT tool_use_id,min(created_at) FILTER(WHERE kind='tool_use') started,min(created_at) FILTER(WHERE kind='tool_result') ended
		 FROM conversation_activities WHERE conversation_id=$1 AND tool_use_id<>'' GROUP BY tool_use_id
		) SELECT (SELECT min(created_at) FROM conversation_activities WHERE conversation_id=$1 AND NOT is_error AND kind IN('thinking','text','tool_use')),
		 (SELECT sum(GREATEST(0,extract(epoch FROM ended-started)*1000)) FROM calls WHERE started IS NOT NULL AND ended IS NOT NULL)`, *step.ConversationID).Scan(&first, &toolMS)
		if err != nil {
			first, toolMS = nil, nil
		}
	}
	return workflowStepTiming(step, now, first, toolMS)
}

func workflowStepTiming(step *db.TaskStep, now time.Time, first *time.Time, toolMS *float64) map[string]any {
	end := now
	if step.FinishedAt != nil {
		end = *step.FinishedAt
	}
	queueEnd := end
	if step.StartedAt != nil {
		queueEnd = *step.StartedAt
	}
	ms := func(d time.Duration) int64 { return max(0, d.Milliseconds()) }
	result := map[string]any{"queue_ms": ms(queueEnd.Sub(step.CreatedAt)), "elapsed_ms": ms(end.Sub(step.CreatedAt)), "first_response_ms": nil, "tool_ms": nil}
	if step.StartedAt != nil {
		result["execution_ms"] = ms(end.Sub(*step.StartedAt))
		if first != nil {
			result["first_response_ms"] = ms(first.Sub(*step.StartedAt))
		}
		if toolMS != nil {
			result["tool_ms"] = int64(*toolMS)
		}
	}
	return result
}
