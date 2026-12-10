package server

import (
	"context"
	"encoding/json"
	"time"

	"lansu/db"
	actool "xbai/tool"
)

func (s *Server) executorAnalysisBatchTool() actool.Tool {
	return roTool("get_task_analysis_results", "执行者同时收取本意图的两项分析，共享一次最多120秒等待（默认60秒，完成即提前返回）。优先于轮流等JS和组件；返回每项实际结果、同步文件和回执。只有当前意图拥有的分析可读，Auto仍独立收取。", objSchema(map[string]any{"delegation_ids": map[string]any{"type": "array", "minItems": 1, "maxItems": 2, "items": map[string]any{"type": "integer", "minimum": 1}}, "wait_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": maxControllerWaitSeconds, "default": defaultDelegationWaitSeconds}}, "delegation_ids"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var args struct {
			IDs  []int64 `json:"delegation_ids"`
			Wait *int    `json:"wait_seconds"`
		}
		if json.Unmarshal(raw, &args) != nil || len(args.IDs) == 0 || len(args.IDs) > 2 || args.Wait != nil && (*args.Wait < 0 || *args.Wait > maxControllerWaitSeconds) {
			return actool.Errorf("需要1到2个实际delegation_id和0到120秒共享等待"), nil
		}
		row, _, info, err := s.executorAnalysisCaller(ctx)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		seconds := defaultDelegationWaitSeconds
		if args.Wait != nil {
			seconds = *args.Wait
		}
		started := time.Now()
		until := started.Add(time.Duration(seconds) * time.Second)
		seen := map[int64]bool{}
		for _, id := range args.IDs {
			if id <= 0 || seen[id] {
				return actool.Errorf("分析编号无效或重复"), nil
			}
			seen[id] = true
		}
		var jobs []*db.AgentDelegation
		for {
			jobs = nil
			active := false
			for _, id := range args.IDs {
				job, e := s.m.pg.AgentDelegation(id)
				if e != nil || job == nil || job.ParentConversationID != row.ConversationID || job.AnalysisTaskID == nil || *job.AnalysisTaskID != info.TaskID {
					return actool.Errorf("批次含不属于当前执行意图的分析；未收取任何结果"), nil
				}
				allowed, e := s.m.pg.AnalysisRecipient(ctx, job.ID, info.IntentID)
				if e != nil || !allowed {
					return actool.Errorf("批次含不属于当前执行意图的分析；未收取任何结果"), nil
				}
				jobs = append(jobs, job)
				active = active || job.State == "queued" || job.State == "running"
			}
			if !active || !time.Now().Before(until) {
				break
			}
			pollStep := 250 * time.Millisecond
			if time.Since(started) >= 5*time.Second {
				pollStep = 1000 * time.Millisecond
			}
			timer := time.NewTimer(pollStep)
			select {
			case <-ctx.Done():
				timer.Stop()
				return actool.Errorf("共享等待已取消"), nil
			case <-timer.C:
			}
		}
		var reader actool.Tool
		for _, tool := range s.executorAnalysisTools() {
			if tool.Spec().Name == "get_task_analysis_result" {
				reader = tool
				break
			}
		}
		results := []json.RawMessage{}
		for _, job := range jobs {
			input, _ := json.Marshal(map[string]any{"delegation_id": job.ID, "wait_seconds": 0})
			result, e := actool.CallResult(ctx, reader, input, nil)
			if e != nil || result.IsError {
				return actool.Errorf("批次读取未完成；已成功项保留回执，请按实际状态重试"), nil
			}
			results = append(results, json.RawMessage(result.Output))
		}
		return jsonResult(map[string]any{"results": results, "next": "逐项使用真实结果；files_synchronized/content_complete为true的交付已校验，无需重复列目录或读相同正文。仍在运行的项沿原编号等待，失败如实处理，不重派。"})
	})
}
