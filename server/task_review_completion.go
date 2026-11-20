package server

import (
	"context"
	"database/sql"
	"fmt"
)

// A normal review conversation is complete only after its bound task has an
// explicit draft verdict. Neither free-form text nor token/turn exhaustion can
// publish acceptance or silently trigger another reviewer.
func (s *Server) taskReviewDeliveryCheck(ctx context.Context, conversationID int64) error {
	var verdict string
	err := s.m.pg.QueryRowContext(ctx, `SELECT r.review_verdict FROM agent_task_runs r JOIN agent_delegations d ON d.id=r.review_delegation_id WHERE d.child_conversation_id=$1`, conversationID).Scan(&verdict)
	if err == sql.ErrNoRows {
		return nil
	}
	if err != nil {
		return fmt.Errorf("读取任务验收提交状态失败")
	}
	if verdict != "accepted" && verdict != "incomplete" && verdict != "blocked" {
		return fmt.Errorf("尚未调用record_agent_task_review提交结构化验收结论；用get_agent_task_review_context核对原始要求、实际文件和review_evidence后记录accepted/incomplete/blocked，再给简短答复")
	}
	return nil
}
