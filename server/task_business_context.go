package server

import (
	"context"
	"errors"
	"fmt"
	"lansu/agent"
	"lansu/db"
	"lansu/intercept"
	"lansu/traffic"
	"xbai/llm"
)

func (s *Server) liveRetestAuthentication(ctx context.Context, taskID int64) bool {
	metadata := agent.BusinessRunFrom(ctx)
	if metadata.Mode != "active_retest" || metadata.TaskID != taskID {
		return false
	}
	var valid bool
	err := s.m.pg.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE r.conversation_id=$1 AND r.status='running' AND r.purpose='retest' AND f.task_id=$2)`, intercept.ConvIDFromContext(ctx), taskID).Scan(&valid)
	return err == nil && valid
}

func (s *Server) authRequestBusinessContext(ctx context.Context, request *db.AuthRequest) context.Context {
	if request.ConversationID == nil {
		return ctx
	}
	r, err := s.m.pg.FindingRetestForConversation(ctx, *request.ConversationID)
	if err != nil || r == nil || r.Status != "running" || r.Purpose == "review" {
		return ctx
	}
	f, err := s.m.pg.GetFinding(r.FindingID)
	if err != nil || f == nil || f.TaskID == nil || *f.TaskID != request.TaskID {
		return ctx
	}
	meta := agent.BusinessRun{Mode: "active_retest", TaskID: request.TaskID, FindingID: r.FindingID}
	if s.m.traffic != nil {
		if bindings, e := s.m.traffic.CaptureBindings(request.TaskID); e == nil {
			for _, binding := range bindings {
				if binding.State == "active" && binding.App == fmt.Sprintf("retest:%d", r.ID) {
					meta.Proxy = binding.Address
					meta.ProxyCA = s.m.traffic.CACertPath()
					break
				}
			}
		}
	}
	return agent.WithBusinessRun(intercept.WithConvID(ctx, *request.ConversationID), meta)
}

func (s *Server) retestRunContext(ctx context.Context, r *db.FindingRetest) (context.Context, func(), error) {
	cleanup := func() {}
	f, err := s.m.pg.GetFinding(r.FindingID)
	if err != nil || f == nil {
		return ctx, cleanup, errors.New("关联漏洞记录不可用")
	}
	var taskID int64
	if f.TaskID != nil {
		taskID = *f.TaskID
	}
	_, _, reviewErr := s.reviewContext(ctx)
	readOnly := reviewErr == nil || r.Purpose == "review" || r.Status != "pending" && r.Status != "running"
	mode := "active_retest"
	if readOnly {
		mode = "review"
	}
	if r.Purpose == "review" {
		ctx = llm.WithStreamIdleCap(ctx, s.verificationStreamIdle())
		ctx = llm.WithStreamFirstByteCap(ctx, s.verificationFirstByte())
		if lvl := s.verificationThinkingLevel(); lvl != "" && agent.TurnThinkingFrom(ctx) == "" {
			ctx = agent.WithTurnThinking(ctx, lvl)
		}
	}
	metadata := agent.BusinessRun{Mode: mode, TaskID: taskID, FindingID: r.FindingID}
	if r.TaskStepID != nil {
		metadata.StepID = *r.TaskStepID
	}
	if taskID > 0 {
		info := agent.RunInfoFrom(ctx)
		info.TaskID = taskID
		if task := s.m.ResolveTask(fmt.Sprint(taskID)); task != nil {
			info.ExplorationID = task.ExpID
		}
		ctx = agent.WithRunInfo(ctx, info)
	}
	if !readOnly {
		if taskID <= 0 {
			return ctx, cleanup, errors.New("原任务缺失，不能主动复现")
		}
		if err = s.captureTaskWritable(taskID); err != nil {
			return ctx, cleanup, err
		}
		if s.m.traffic == nil {
			return ctx, cleanup, errors.New("复现采集存储不可用")
		}
		binding, e := s.m.traffic.CreateCaptureBinding(traffic.CaptureBinding{TaskID: taskID, Platform: "generic", App: fmt.Sprintf("retest:%d", r.ID)})
		if e != nil {
			return ctx, cleanup, fmt.Errorf("创建独立复现采集通道失败: %w", e)
		}
		metadata.Proxy, metadata.ProxyCA = binding.Address, s.m.traffic.CACertPath()
		cleanup = func() { _ = s.m.traffic.StopCaptureBinding(binding.ID) }
		ctx = intercept.WithTaskContext(ctx, fmt.Sprint(taskID), fmt.Sprintf("retester · #%d", r.ID), nil)
	}
	return agent.WithBusinessRun(ctx, metadata), cleanup, nil
}
