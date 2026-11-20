package server

import (
	"context"
	"encoding/json"
	"fmt"

	"lansu/agent"
	"lansu/db"
	"lansu/traffic"
	actool "xbai/tool"
)

func (s *Server) agentTaskMaterialsTool() actool.Tool {
	return roTool("list_agent_task_materials", "列出自己正式任务已保存的材料及真实 traffic_id/record_id，供 delegate_task_analysis 使用；只读索引、不发请求、不读取正文或凭据。traffic_cursor 为上页 next_traffic_cursor，研究记录沿 get_agent_task_analysis 分页。先核对 analysis_delegations，避免重复派发。", objSchema(map[string]any{
		"task_id":        strParam("当前总控拥有的真实任务 ID"),
		"traffic_kind":   map[string]any{"type": "string", "enum": []string{"javascript"}, "description": "只找已保存的 JS 材料；省略时列全部类型"},
		"traffic_cursor": map[string]any{"type": "integer", "minimum": 0},
		"limit":          map[string]any{"type": "integer", "minimum": 1, "maximum": 20, "default": 8},
	}, "task_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var args struct {
			TaskID string `json:"task_id"`
			Cursor int64  `json:"traffic_cursor"`
			Limit  int    `json:"limit"`
			Kind   string `json:"traffic_kind"`
		}
		if json.Unmarshal(raw, &args) != nil || args.Cursor < 0 || args.Limit < 0 || args.Limit > 20 || args.Kind != "" && args.Kind != "javascript" {
			return actool.Errorf("材料清单参数无效"), nil
		}
		row, _, err := s.ownedAgentTask(ctx, args.TaskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if args.Limit == 0 {
			args.Limit = 8
		}
		index, err := s.controllerTaskMaterials(ctx, row, args.Cursor, args.Limit, args.Kind)
		if err != nil {
			return actool.Errorf("读取本任务保存材料清单失败"), nil
		}
		return jsonResult(index)
	})
}

func (s *Server) controllerTaskMaterials(ctx context.Context, row *db.AgentTaskRun, cursor int64, limit int, kinds ...string) (map[string]any, error) {
	items := []traffic.TaskMaterialRef{}
	javascript := []traffic.TaskMaterialRef{}
	var next int64
	if s.m.traffic != nil {
		var err error
		items, next, err = s.m.traffic.TaskResponseMaterials(ctx, row.TaskID, cursor, limit, kinds...)
		if err != nil {
			return nil, err
		}
		if cursor == 0 {
			javascript, _, err = s.m.traffic.TaskResponseMaterials(ctx, row.TaskID, 0, 3, "javascript")
			if err != nil {
				return nil, err
			}
		}
	}
	records, total, err := s.m.pg.ListResearchItems(ctx, row.TaskID, "", 0, 4)
	if err != nil {
		return nil, err
	}
	research := []map[string]any{}
	for _, item := range records {
		research = append(research, map[string]any{"record_id": item.ID, "kind": item.Kind, "version": item.Version, "title": firstLine(item.Payload.Title, 160)})
	}
	jobs, err := s.m.pg.ListAgentDelegations(row.ConversationID)
	if err != nil {
		return nil, err
	}
	analysis := []map[string]any{}
	for _, job := range jobs {
		if job.AnalysisTaskID != nil && *job.AnalysisTaskID == row.TaskID {
			receipts, e := s.m.pg.AnalysisReceipts(ctx, job.ID)
			if e != nil {
				return nil, e
			}
			analysis = append(analysis, map[string]any{"delegation_id": job.ID, "agent_key": job.AgentKey, "state": job.State, "delivered": job.Delivered, "requested_by_intent_id": job.RequestedByIntentID, "requested_by_agent": job.RequestedByAgent, "executor_collected": job.ExecutorCollected, "recipients": receipts})
		}
	}
	return map[string]any{
		"task_id": fmt.Sprint(row.TaskID), "scope": "saved_material_only",
		"reader": "list_agent_task_materials", "traffic": items,
		"javascript_preview":  javascript,
		"next_traffic_cursor": next, "traffic_complete": next == 0,
		"research": research, "research_total": total, "research_reader": "get_agent_task_analysis",
		"analysis_delegations": analysis,
		"analysis_advice":      s.taskAnalysisAdvice(row, items, records, jobs, agent.RunInfoFrom(ctx).IntentID > 0),
		"next":                 "按真实材料和缺口选择分析角色，用 traffic_id/record_id 调用 delegate_task_analysis，再收取结果并反馈原任务；先核对已有委派避免重复。有更多流量时沿 next_traffic_cursor 翻页，研究记录用 get_agent_task_analysis 读全；无适合材料时继续观察，不为展示协作重复请求目标。",
	}, nil
}
