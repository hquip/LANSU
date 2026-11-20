package db

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
)

type ResearchDispatchInput struct {
	NewIntent         *ResearchNewIntent `json:"new_intent,omitempty"`
	ItemID            string             `json:"item_id"`
	Version           int64              `json:"version"`
	Action            string             `json:"action"`
	Reason            string             `json:"reason"`
	ResumeCondition   string             `json:"resume_condition,omitempty"`
	SuccessorIntentID int64              `json:"successor_intent_id,omitempty"`
	FactIDs           []int64            `json:"fact_ids,omitempty"`
	EvidenceIDs       []string           `json:"evidence_ids,omitempty"`
}
type ResearchNewIntent struct {
	Summary            string   `json:"summary"`
	BusinessPurpose    string   `json:"business_purpose"`
	NormalBehavior     string   `json:"normal_behavior"`
	SecurityBoundary   string   `json:"security_boundary"`
	Hypothesis         string   `json:"hypothesis"`
	VerificationPlan   []string `json:"verification_plan"`
	CompletionCriteria []string `json:"completion_criteria"`
}

func (s *ExplorationStore) DispatchResearchPending(ctx context.Context, input ResearchDispatchInput) (ResearchPendingPage, error) {
	var empty ResearchPendingPage
	kind, id, err := ParseResearchPendingID(input.ItemID)
	if err != nil {
		return empty, err
	}
	if input.Version < 0 || strings.TrimSpace(input.Reason) == "" || len(input.Reason) > 2048 || len(input.FactIDs) > 16 || len(input.EvidenceIDs) > 16 {
		return empty, errors.New("处置须提供当前版本、明确理由和有界证据")
	}
	if input.Action != "defer" && input.Action != "ack_blocked" && input.Action != "handoff" && input.Action != "resume" {
		return empty, errors.New("无效处置动作")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback()
	var taskID int64
	var taskStatus string
	var taskPaused bool
	if err = tx.QueryRowContext(ctx, "SELECT id,status,paused FROM tasks WHERE exploration_id=$1 FOR UPDATE", s.expID).Scan(&taskID, &taskStatus, &taskPaused); err != nil {
		return empty, err
	}
	if (input.Action == "handoff" || input.Action == "resume") && (IsTerminal(taskStatus) || taskPaused) {
		return empty, errors.New("请先恢复任务，再交接或续接执行")
	}
	if input.NewIntent != nil && (input.Action != "handoff" || input.SuccessorIntentID != 0) {
		return empty, errors.New("new_intent 只能用于原子创建接管意图，不能同时指定已有接管者")
	}
	if err = LockTaskEvidenceTx(tx, taskID); err != nil {
		return empty, err
	}
	var raw json.RawMessage
	var state string
	var version int64
	if kind == "intent" {
		err = tx.QueryRowContext(ctx, "SELECT payload,state,content_version FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state<>'deleted' FOR UPDATE", id, s.expID).Scan(&raw, &state, &version)
	} else {
		err = tx.QueryRowContext(ctx, "SELECT payload,payload->>'state',version FROM research_items WHERE id=$1 AND task_id=$2 AND kind=$3 FOR UPDATE", id, taskID, kind).Scan(&raw, &state, &version)
	}
	if err != nil {
		return empty, err
	}
	if version != input.Version {
		return empty, errors.New("事项版本已变化，请重新读取未结清单")
	}
	var payload map[string]any
	if json.Unmarshal(raw, &payload) != nil {
		return empty, errors.New("事项数据无效")
	}
	var oldDispatch ResearchDispatch
	if v, ok := payload["_research_dispatch"]; ok {
		body, _ := json.Marshal(v)
		_ = json.Unmarshal(body, &oldDispatch)
	}
	from := id
	if kind != "intent" {
		from = 0
		switch v := payload["intent_id"].(type) {
		case float64:
			from = int64(v)
		}
	}
	disposition := ResearchDispatch{Action: input.Action, BasisVersion: version + 1, Reason: strings.TrimSpace(input.Reason), ResumeCondition: strings.TrimSpace(input.ResumeCondition), SuccessorIntentID: input.SuccessorIntentID, FromIntentID: from, FactIDs: input.FactIDs, EvidenceIDs: input.EvidenceIDs}
	p := InvestigationFromPayload(raw).Progress
	if (kind == "case" && (state == "closed" || state == "reviewed")) || (kind == "chain" && (state == "reviewed" || state == "retracted")) || (kind == "service_change" && state == "closed") {
		return empty, errors.New("事项已经结清，请重新读取未结清单")
	}
	if kind == "intent" && state == "done" && (p == nil || (p.Status == "complete" && p.Validated && p.RunID == InvestigationFromPayload(raw).RunID)) {
		return empty, errors.New("意图已经有效结束，无需处置")
	}
	if kind == "case" && from > 0 && input.Action == "handoff" {
		var ownerState string
		if tx.QueryRowContext(ctx, "SELECT state FROM exploration_nodes WHERE id=$1 AND exploration_id=$2", from, s.expID).Scan(&ownerState) == nil && (ownerState == "open" || ownerState == "running" || ownerState == "paused") {
			return empty, errors.New("该 case 已有关联意图正在处理，不能重复转派")
		}
	}
	for _, fid := range input.FactIDs {
		var owned bool
		if err = tx.QueryRowContext(ctx, "SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='fact')", fid, s.expID).Scan(&owned); err != nil || !owned {
			return empty, errors.New("输入事实不属于当前任务")
		}
	}
	for _, eid := range input.EvidenceIDs {
		found := false
		if p != nil {
			for _, e := range p.Evidence {
				if e.ID == eid {
					found = true
					break
				}
			}
		}
		if !found && from > 0 {
			var ownerRaw json.RawMessage
			if tx.QueryRowContext(ctx, "SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'", from, s.expID).Scan(&ownerRaw) == nil {
				if prior := InvestigationFromPayload(ownerRaw).Progress; prior != nil {
					for _, e := range prior.Evidence {
						if e.ID == eid {
							found = true
							break
						}
					}
				}
			}
		}
		if !found {
			return empty, errors.New("输入证据未在本事项来源意图中取得")
		}
	}
	if kind == "intent" && state == "running" {
		return empty, errors.New("意图仍在执行，请先使用现有停止/暂停入口，不能静默改写其交接")
	}
	switch input.Action {
	case "defer":
		if kind == "service_change" {
			return empty, errors.New("业务变更不能通过暂缓绕过清理和计费核对；请恢复、关闭或记录真实阻塞")
		}
		if kind == "intent" && state == "open" {
			state = "stopped"
		}
	case "ack_blocked":
		if state != "blocked" && (p == nil || p.Status != "blocked") {
			return empty, errors.New("只有真实受阻事项可登记等待")
		}
		if disposition.ResumeCondition == "" {
			if p != nil {
				disposition.ResumeCondition = p.ResumeCondition
			} else {
				disposition.ResumeCondition, _ = payload["resume_condition"].(string)
			}
		}
		if strings.TrimSpace(disposition.ResumeCondition) == "" {
			return empty, errors.New("等待必须明确恢复条件")
		}
	case "handoff":
		if kind == "intent" && state == "paused" {
			return empty, errors.New("来源意图已暂停，请先明确恢复或停止，不能以交接绕过暂停")
		}
		if kind == "intent" && state == "open" {
			state = "stopped"
		}
		if input.NewIntent != nil {
			plan := input.NewIntent
			if strings.TrimSpace(plan.Summary) == "" || strings.TrimSpace(plan.Hypothesis) == "" || strings.TrimSpace(plan.BusinessPurpose) == "" || strings.TrimSpace(plan.NormalBehavior) == "" || strings.TrimSpace(plan.SecurityBoundary) == "" || len(plan.VerificationPlan) == 0 || len(plan.VerificationPlan) > 8 || len(plan.CompletionCriteria) == 0 || len(plan.CompletionCriteria) > 8 {
				return empty, errors.New("新接管意图需明确业务模型、假设、验证计划和完成条件")
			}
			body, _ := json.Marshal(plan)
			if len(body) > 16384 {
				return empty, errors.New("接管计划超过大小预算")
			}
			var child map[string]any
			_ = json.Unmarshal(body, &child)
			if from > 0 {
				var sourceRaw json.RawMessage
				if tx.QueryRowContext(ctx, "SELECT payload FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent'", from, s.expID).Scan(&sourceRaw) == nil {
					var prior map[string]any
					_ = json.Unmarshal(sourceRaw, &prior)
					if assets, ok := prior["asset_ids"]; ok {
						child["asset_ids"] = assets
					}
				}
			}
			body, _ = json.Marshal(child)
			if err = tx.QueryRowContext(ctx, "INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin) VALUES($1,'intent',$2,7,'open','research_handoff') RETURNING id", s.expID, string(jsonbClean(body))).Scan(&input.SuccessorIntentID); err != nil {
				return empty, err
			}
			disposition.SuccessorIntentID = input.SuccessorIntentID
			if from > 0 {
				if _, err = tx.ExecContext(ctx, "INSERT INTO exploration_anchors(node_id,asset_id) SELECT $1,asset_id FROM exploration_anchors WHERE node_id=$2 ON CONFLICT DO NOTHING", input.SuccessorIntentID, from); err != nil {
					return empty, err
				}
			}
		}
		if input.SuccessorIntentID <= 0 || input.SuccessorIntentID == from {
			return empty, errors.New("请选择不同的、本任务内待执行的接管意图")
		}
		if len(input.FactIDs) == 0 && len(input.EvidenceIDs) == 0 {
			return empty, errors.New("交接需要真实输入事实或来源意图的证据引用")
		}
		var targetRaw json.RawMessage
		var targetState string
		if err = tx.QueryRowContext(ctx, "SELECT payload,state FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE", input.SuccessorIntentID, s.expID).Scan(&targetRaw, &targetState); err != nil {
			return empty, errors.New("接管意图不存在于当前任务")
		}
		if targetState != "open" {
			return empty, errors.New("接管意图必须尚未执行，以保证启动时读到输入契约")
		}
		if from > 0 {
			var cycle bool
			if err = tx.QueryRowContext(ctx, `WITH RECURSIVE downstream(id) AS(SELECT $1::bigint UNION SELECT e.dst_id FROM exploration_edges e JOIN downstream d ON d.id=e.src_id WHERE e.exploration_id=$3 AND e.rel IN('derived_from','spawns')) SELECT EXISTS(SELECT 1 FROM downstream WHERE id=$2)`, input.SuccessorIntentID, from, s.expID).Scan(&cycle); err != nil {
				return empty, err
			}
			if cycle {
				return empty, errors.New("交接会产生依赖环")
			}
		}
		var target map[string]any
		if json.Unmarshal(targetRaw, &target) != nil {
			return empty, errors.New("接管意图数据无效")
		}
		inputs, _ := target["research_inputs"].([]any)
		if len(inputs) >= 8 {
			return empty, errors.New("单个意图输入来源超过8项，请拆分明确的验证阶段")
		}
		for _, v := range inputs {
			if m, ok := v.(map[string]any); ok && m["item_id"] == input.ItemID {
				return empty, errors.New("该接管意图已接收此事项输入，不能重复交接")
			}
		}
		inputs = append(inputs, map[string]any{"item_id": input.ItemID, "source_version": version, "source_intent_id": from, "fact_ids": input.FactIDs, "evidence_ids": input.EvidenceIDs, "contract": disposition.Reason, "next_action": pendingNextAction(payload, kind)})
		target["research_inputs"] = inputs
		body, _ := json.Marshal(target)
		if _, err = tx.ExecContext(ctx, "UPDATE exploration_nodes SET payload=$3,content_version=content_version+1 WHERE id=$1 AND exploration_id=$2", input.SuccessorIntentID, s.expID, string(jsonbClean(body))); err != nil {
			return empty, err
		}
		if from > 0 {
			if _, err = tx.ExecContext(ctx, "INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,'derived_from',$3) ON CONFLICT DO NOTHING", s.expID, from, input.SuccessorIntentID); err != nil {
				return empty, err
			}
		}
		if kind == "case" {
			payload["intent_id"] = input.SuccessorIntentID
		}
	case "resume":
		if kind != "intent" || oldDispatch.Action != "handoff" || oldDispatch.BasisVersion != version {
			return empty, errors.New("只对尚待接收结果的交接来源意图续接；case/chain 请用原账本接口核对更新")
		}
		if state != "blocked" && state != "exhausted" && state != "stopped" {
			return empty, errors.New("来源意图当前不能续接")
		}
		var ownerRaw json.RawMessage
		var ownerState string
		if err = tx.QueryRowContext(ctx, "SELECT payload,state FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE", oldDispatch.SuccessorIntentID, s.expID).Scan(&ownerRaw, &ownerState); err != nil {
			return empty, err
		}
		owner := InvestigationFromPayload(ownerRaw)
		if ownerState != "done" || owner.Progress == nil || !owner.Progress.Validated || owner.Progress.Status != "complete" || owner.Progress.RunID != owner.RunID {
			return empty, errors.New("接管意图尚未完成有效验收")
		}
		output := owner.Progress.RunID + ":" + owner.Progress.Fingerprint
		results, _ := payload["research_results"].([]any)
		for _, v := range results {
			if m, ok := v.(map[string]any); ok && m["output"] == output {
				return empty, errors.New("此结果已经接收，不能用同一结果重复重启")
			}
		}
		results = append(results, map[string]any{"owner_intent_id": oldDispatch.SuccessorIntentID, "output": output, "summary": owner.Progress.Summary, "evidence": owner.Progress.Evidence})
		if len(results) > 16 {
			return empty, errors.New("接收结果超过16项，请先核对原问题并明确处置")
		}
		payload["research_results"] = results
		state = "open"
		disposition.SuccessorIntentID = oldDispatch.SuccessorIntentID
		disposition.AcceptedOutput = output
	}
	payload["_research_dispatch"] = disposition
	body, _ := json.Marshal(payload)
	if kind == "intent" {
		_, err = tx.ExecContext(ctx, "UPDATE exploration_nodes SET payload=$3,state=$4,completed_at=CASE WHEN $4='open' THEN NULL ELSE completed_at END,blocked_reason=NULL,content_version=content_version+1 WHERE id=$1 AND exploration_id=$2", id, s.expID, string(jsonbClean(body)), state)
	} else {
		_, err = tx.ExecContext(ctx, "UPDATE research_items SET payload=$3,version=version+1,updated_at=now() WHERE id=$1 AND task_id=$2", id, taskID, string(jsonbClean(body)))
	}
	if err != nil {
		return empty, err
	}
	if err = tx.Commit(); err != nil {
		return empty, err
	}
	return s.ListResearchPending(ctx, "", 20, false)
}
func pendingNextAction(payload map[string]any, kind string) string {
	if kind == "intent" {
		body, _ := json.Marshal(payload)
		if p := InvestigationFromPayload(body).Progress; p != nil {
			return p.NextAction
		}
	}
	value, _ := payload["next_action"].(string)
	return value
}
