package server

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"lansu/agent"
	"strings"

	"lansu/db"
	actool "xbai/tool"
)

func (s *Server) steerAgentTaskTool() actool.Tool {
	return wrTool("steer_agent_task", "把已收取的分析工作包反馈给自己任务中正在运行的执行意图，在执行者下一步工具动作前生效；保留上下文，不停止、不重建任务。先读取真实进度和意图ID。这不会强制中断当前长工具调用，也不授权新目标。", objSchema(map[string]any{"request_key": strParam("可选稳定重试标识；同一反馈重试不会重复排队"), "task_id": strParam("当前总控拥有的任务ID"), "intent_id": map[string]any{"type": "integer", "minimum": 1}, "message": strParam("功能、消费者、证据、未知和下一观察的具体反馈，不扩原范围")}, "task_id", "intent_id", "message"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var input struct {
			RequestKey string `json:"request_key"`
			TaskID     string `json:"task_id"`
			IntentID   int64  `json:"intent_id"`
			Message    string `json:"message"`
		}
		if json.Unmarshal(raw, &input) != nil || input.IntentID <= 0 || strings.TrimSpace(input.Message) == "" || len(input.Message) > 12000 {
			return actool.Errorf("请提供真实意图ID和至多12000字节的具体反馈"), nil
		}
		row, task, e := s.ownedAgentTask(ctx, input.TaskID)
		if e != nil {
			return actool.Errorf(e.Error()), nil
		}
		if len(input.RequestKey) > 120 {
			return actool.Errorf("request_key 最多120字节"), nil
		}
		if input.RequestKey == "" {
			input.RequestKey = fmt.Sprintf("feedback:%x", sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%s", row.TaskID, input.IntentID, input.Message))))
		}
		prior, lookupErr := s.m.pg.TaskFeedbackByRequest(ctx, row.ConversationID, input.RequestKey)
		if lookupErr == nil {
			if prior.TaskID != row.TaskID || prior.IntentID != input.IntentID || prior.Message != input.Message {
				return actool.Errorf("request_key 已用于不同反馈"), nil
			}
			return feedbackReceiptResult(prior, true)
		}
		if !errors.Is(lookupErr, sql.ErrNoRows) {
			return actool.Errorf("读取反馈回执失败"), nil
		}
		state := task.lifecycleSnapshot()
		if state.Paused || isTerminalStatus(state.Status) {
			return actool.Errorf("原任务已暂停或结束，不自动恢复"), nil
		}
		node, e := task.Store.GetNode(input.IntentID)
		if e != nil || node == nil || node.Kind != db.KindIntent {
			return actool.Errorf("执行意图不属于当前任务"), nil
		}
		receipt, e := s.engine.queueTaskFeedback(ctx, row.TaskID, input.IntentID, row.ConversationID, input.RequestKey, input.Message)
		if e != nil {
			return actool.Errorf(e.Error()), nil
		}
		return feedbackReceiptResult(receipt, false)
	})
}

func feedbackReceiptResult(receipt db.TaskFeedback, reused bool) (actool.Result, error) {
	return jsonResult(map[string]any{"queued": receipt.State == "queued", "feedback_id": receipt.ID, "task_id": fmt.Sprint(receipt.TaskID), "intent_id": receipt.IntentID, "state": receipt.State, "outcome": receipt.Outcome, "note": receipt.Note, "reused": reused, "effective_at": "before_next_worker_tool_or_finish", "confirmation": "get_agent_task.feedback_receipts；acknowledged 表示执行者确认接收和处理意见，不等于任务验收通过"})
}

func (s *Server) acknowledgeTaskFeedbackTool() actool.Tool {
	return wrTool("ack_agent_task_feedback", "执行者确认当前意图收到的总控反馈，记录 accepted/blocked/not_applicable 及处理意见；这不是任务验收。只能确认平台绑定到当前执行上下文的回执，不接受模型提供任务或意图权限。", objSchema(map[string]any{"feedback_id": map[string]any{"type": "integer", "minimum": 1}, "outcome": map[string]any{"type": "string", "enum": []string{"accepted", "blocked", "not_applicable"}}, "note": strParam("具体接收意见、计划调整或阻塞原因，不声称尚未执行的步骤已经完成")}, "feedback_id", "outcome", "note"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var input struct {
			ID      int64  `json:"feedback_id"`
			Outcome string `json:"outcome"`
			Note    string `json:"note"`
		}
		info := agent.RunInfoFrom(ctx)
		if json.Unmarshal(raw, &input) != nil || info.TaskID <= 0 || info.IntentID <= 0 || input.ID <= 0 || strings.TrimSpace(input.Note) == "" || len(input.Note) > 4000 {
			return actool.Errorf("需要当前执行意图与有效反馈回执"), nil
		}
		f, err := s.m.pg.AcknowledgeTaskFeedback(ctx, info.TaskID, info.IntentID, input.ID, input.Outcome, input.Note)
		if err != nil {
			return actool.Errorf("回执不属于当前执行意图，或尚未送达"), nil
		}
		return jsonResult(f)
	})
}
