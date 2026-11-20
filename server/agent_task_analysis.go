package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"unicode/utf8"

	actool "xbai/tool"
)

func (s *Server) agentTaskAnalysisTool() actool.Tool {
	return roTool("get_agent_task_analysis", "读取当前总控自己创建的任务分析，向 Auto 交接功能、组件输入链与漏洞验证工作包。无 record_id 时分页列出研究记录；有 record_id 时按字节 offset/length 读取完整 JSON 正文，沿 next_offset 到 complete=true。只读本总控拥有任务，不能指定其他任务获取资料；分析假设不等于漏洞已确认。", objSchema(map[string]any{
		"task_id":   strParam("当前总控拥有的真实任务 ID"),
		"record_id": map[string]any{"type": "integer", "minimum": 1, "description": "清单返回的记录 ID；省略时列清单"},
		"kind":      map[string]any{"type": "string", "enum": []string{"feature", "case", "chain", "service_change"}},
		"offset":    map[string]any{"type": "integer", "minimum": 0, "description": "清单页偏移；读取正文时为字节偏移，沿用 next_offset"},
		"limit":     map[string]any{"type": "integer", "minimum": 1, "maximum": 20, "default": 8},
		"length":    map[string]any{"type": "integer", "minimum": 4, "maximum": 8192, "default": 4096},
	}, "task_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		var args struct {
			TaskID   string `json:"task_id"`
			RecordID int64  `json:"record_id"`
			Kind     string `json:"kind"`
			Offset   int    `json:"offset"`
			Limit    int    `json:"limit"`
			Length   int    `json:"length"`
		}
		if json.Unmarshal(raw, &args) != nil || args.RecordID < 0 || args.Offset < 0 || args.Limit < 0 || args.Limit > 20 || args.Length < 0 || args.Length > 8192 || args.Length > 0 && args.Length < 4 {
			return actool.Errorf("分析读取参数无效；清单 limit=1..20，正文 length=4..8192"), nil
		}
		row, _, err := s.ownedAgentTask(ctx, args.TaskID)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if args.RecordID == 0 {
			limit := args.Limit
			if limit == 0 {
				limit = 8
			}
			items, total, err := s.m.pg.ListResearchItems(ctx, row.TaskID, args.Kind, args.Offset, limit)
			if err != nil {
				return actool.Errorf("读取分析清单失败：" + err.Error()), nil
			}
			list := []map[string]any{}
			for _, item := range items {
				list = append(list, map[string]any{"id": item.ID, "kind": item.Kind, "key": item.Key, "version": item.Version, "title": firstLine(item.Payload.Title, 160), "reported_state": item.Payload.State, "feature_id": item.Payload.FeatureID, "verification_state": item.VerificationState})
			}
			var next any
			if args.Offset+len(items) < total {
				next = args.Offset + len(items)
			}
			return jsonResult(map[string]any{"task_id": args.TaskID, "items": list, "total": total, "offset": args.Offset, "next_offset": next, "complete": next == nil, "reader": "按 record_id 读取正文；正文也需沿 next_offset 读到 complete=true", "handoff_to": "auto", "validation_role": "pentest", "coverage_note": "分析覆盖和研究状态不代表漏洞已验证"})
		}
		item, err := s.m.pg.ResearchItem(ctx, row.TaskID, args.RecordID)
		if err != nil {
			return actool.Errorf("分析记录不存在或不属于本任务"), nil
		}
		body, err := json.Marshal(item)
		if err != nil {
			return actool.Errorf("分析记录编码失败"), nil
		}
		length := args.Length
		if length == 0 {
			length = 4096
		}
		if args.Offset > len(body) || args.Offset < len(body) && !utf8.RuneStart(body[args.Offset]) {
			return actool.Errorf("正文 offset 无效，请沿用返回的 next_offset"), nil
		}
		end := min(len(body), args.Offset+length)
		for end < len(body) && end > args.Offset && !utf8.RuneStart(body[end]) {
			end--
		}
		return jsonResult(map[string]any{"task_id": args.TaskID, "record_id": item.ID, "kind": item.Kind, "version": item.Version, "format": "json", "offset": args.Offset, "next_offset": end, "total_bytes": len(body), "complete": end == len(body), "sha256": fmt.Sprintf("%x", sha256.Sum256(body)), "content": string(body[args.Offset:end])})
	})
}
