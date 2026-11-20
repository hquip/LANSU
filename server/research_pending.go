package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"lansu/agent"
	"lansu/db"
	"net/http"
	"strconv"
	actool "xbai/tool"
)

func (s *Server) researchPendingTools() []actool.Tool {
	return []actool.Tool{
		roTool("research_list_pending", "读取当前任务全部未结意图、case、chain 与业务恢复事项的统一分页清单。绕过最近窗口和冷摘要；summary 是全量计数，items 是当前页，has_more 时按 next_cursor 继续。active/handed_off 等已有接管者，不重复派发；attention/awaiting_reconciliation 需要处置。等待与暂缓仍可查询，不代表安全或漏洞确认。", objSchema(map[string]any{"cursor": strParam("上一页 next_cursor，首轮留空"), "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 50}, "attention_only": map[string]any{"type": "boolean", "description": "只看需主控决策的事项"}}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			taskID, err := s.researchTask(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			task, err := s.m.pg.GetTask(taskID)
			if err != nil || task == nil {
				return actool.Errorf("任务不可用"), nil
			}
			var input struct {
				Cursor        string
				Limit         int
				AttentionOnly bool `json:"attention_only"`
			}
			if json.Unmarshal(raw, &input) != nil {
				return actool.Errorf("清单参数无效"), nil
			}
			if input.Limit == 0 {
				input.Limit = 20
			}
			result, err := s.m.pg.Exploration(task.ExplorationID).ListResearchPending(ctx, input.Cursor, input.Limit, input.AttentionOnly)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(result)
		}),
		wrTool("research_dispatch_pending", "明确处置当前任务未结事项：handoff 使用 new_intent 原子创建并绑定接管意图与真实输入，或绑定已有待执行意图；resume 在接管者有效完成后让来源意图接收结果；ack_blocked 登记真实阻塞的恢复条件；defer 有理由暂缓并保留记录。必须使用清单当前 item_id/version，不能改漏洞确认状态。运行中意图须先用原停止入口，跨任务、循环交接、空输入或旧版本会拒绝。case/chain 的验证结论继续由原 research_save_* 更新，不因子任务完成自动关闭。", objSchema(map[string]any{"new_intent": pendingNewIntentSchema(), "item_id": strParam("清单稳定ID，如 intent:123 或 case:456"), "version": map[string]any{"type": "integer", "minimum": 0}, "action": map[string]any{"type": "string", "enum": []string{"handoff", "resume", "ack_blocked", "defer"}}, "reason": strParam("具体理由或交接契约；不是安全结论"), "resume_condition": strParam("等待的恢复条件"), "successor_intent_id": map[string]any{"type": "integer", "minimum": 1}, "fact_ids": map[string]any{"type": "array", "maxItems": 16, "items": map[string]any{"type": "integer", "minimum": 1}}, "evidence_ids": map[string]any{"type": "array", "maxItems": 16, "items": strParam("本事项来源意图内真实证据ID")}}, "item_id", "version", "action", "reason"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			taskID, err := s.researchTask(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result, err := s.dispatchResearchPending(ctx, taskID, raw)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(result)
		}),
	}
}
func (s *Server) dispatchResearchPending(ctx context.Context, taskID int64, raw []byte) (db.ResearchPendingPage, error) {
	var empty db.ResearchPendingPage
	if err := s.captureTaskWritable(taskID); err != nil {
		return empty, err
	}
	var input db.ResearchDispatchInput
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if len(raw) > 32768 || decoder.Decode(&input) != nil {
		return empty, fmt.Errorf("处置参数无效或超过预算")
	}
	task, err := s.m.pg.GetTask(taskID)
	if err != nil || task == nil {
		return empty, fmt.Errorf("任务不可用")
	}
	if input.Action == "handoff" && input.NewIntent != nil && s.m.assets != nil {
		kind, id, parseErr := db.ParseResearchPendingID(input.ItemID)
		if parseErr != nil {
			return empty, parseErr
		}
		from := id
		if kind != "intent" {
			item, e := s.m.pg.ResearchItem(ctx, taskID, id)
			if e != nil {
				return empty, e
			}
			from = item.Payload.IntentID
		}
		if from > 0 {
			rows, e := s.m.pg.QueryContext(ctx, "SELECT a.asset_id FROM exploration_anchors a JOIN exploration_nodes n ON n.id=a.node_id WHERE n.id=$1 AND n.exploration_id=$2", from, task.ExplorationID)
			if e != nil {
				return empty, e
			}
			ids := []int64{}
			for rows.Next() {
				var id int64
				if e = rows.Scan(&id); e != nil {
					rows.Close()
					return empty, e
				}
				ids = append(ids, id)
			}
			e = rows.Err()
			rows.Close()
			if e != nil {
				return empty, e
			}
			hits, e := s.m.assets.CheckAssetsIntercept(taskID, ids)
			if e != nil {
				return empty, e
			}
			if len(hits) > 0 {
				return empty, fmt.Errorf("来源资产当前不允许测试，请先核对资产范围")
			}
		}
	}
	result, err := s.m.pg.Exploration(task.ExplorationID).DispatchResearchPending(ctx, input)
	if err == nil {
		if live := s.m.ResolveTask(strconv.FormatInt(taskID, 10)); live != nil {
			live.Notify()
		}
	}
	return result, err
}
func (s *Server) researchPendingAPI(w http.ResponseWriter, r *http.Request) {
	taskID, ok := pathInt(r, "id")
	if !ok || taskID <= 0 {
		writeErr(w, 400, "任务ID无效")
		return
	}
	task, err := s.m.pg.GetTask(taskID)
	if err != nil || task == nil {
		writeErr(w, 404, "任务不存在")
		return
	}
	if r.Method == "GET" {
		page, err := s.m.pg.Exploration(task.ExplorationID).ListResearchPending(r.Context(), r.URL.Query().Get("cursor"), atoiDefault(r.URL.Query().Get("limit"), 20), r.URL.Query().Get("attention_only") == "true")
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		writeJSON(w, 200, page)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 32768))
	if err != nil {
		writeErr(w, 400, "请求过大")
		return
	}
	value, err := s.dispatchResearchPending(agent.WithRunInfo(r.Context(), agent.RunInfo{TaskID: taskID}), taskID, raw)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, value)
}
