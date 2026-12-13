package server

import (
	"context"
	"strconv"
)

// Send concrete next calls with the changed event, preserving independent
// review and all collection gates. These suggestions never execute themselves.
func (s *Server) controllerCompletionActions(ctx context.Context, snapshot controllerUpdateSnapshot) []map[string]any {
	actions := []map[string]any{}
	if len(snapshot.readyResults()) > 0 || len(snapshot.ReadyStepIDs) > 0 {
		return actions
	}
	for _, signal := range snapshot.Tasks {
		if signal.Paused || signal.Status != "done" || len(signal.AuthIDs) > 0 {
			continue
		}
		id, err := strconv.ParseInt(signal.TaskID, 10, 64)
		if err != nil {
			continue
		}
		row, err := s.m.pg.AgentTaskRun(id)
		if err != nil || row == nil {
			continue
		}
		if row.ReviewDelegationID != nil {
			job, e := s.m.pg.AgentDelegation(*row.ReviewDelegationID)
			if e != nil || job == nil || job.State == "queued" || job.State == "running" {
				continue
			}
			if row.ReviewVerdict == "accepted" && (job.State != "completed" || !job.Delivered) {
				continue
			}
		}
		if row.ReviewVerdict == "accepted" && !row.Collected {
			actions = append(actions, map[string]any{"tool": "get_agent_task", "arguments": map[string]any{"task_id": signal.TaskID, "wait_seconds": 0}, "reason": "独立验收已完成，核对并收取最终状态"})
			continue
		}
		if row.ReviewVerdict != "pending" {
			continue
		}
		var blocked bool
		err = s.m.pg.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM agent_task_steps WHERE task_id=$1 AND (state IN('queued','running') OR NOT auto_collected)) OR EXISTS(SELECT 1 FROM findings f JOIN finding_review_queue q ON q.finding_id=f.id AND q.version=f.verification_version WHERE f.task_id=$1 AND q.state IN('pending','starting','running')) OR EXISTS(SELECT 1 FROM agent_delegations WHERE analysis_task_id=$1 AND NOT delivered)`, id).Scan(&blocked)
		if err != nil || blocked {
			continue
		}
		if s.isFlagFastTrackTask(id, "", "") {
			if !row.Collected {
				actions = append(actions, map[string]any{"tool": "get_agent_task", "arguments": map[string]any{"task_id": signal.TaskID, "wait_seconds": 0}, "reason": "Flag/靶场任务已达标完成，直接收取最终结果并推进下一题"})
			}
			continue
		}
		actions = append(actions, map[string]any{"tool": "request_agent_task_review", "arguments": map[string]any{"task_id": signal.TaskID}, "reason": "执行与已请求步骤均已结束并收取，现在可发起独立任务验收，无需继续空等"})
	}
	return actions
}
