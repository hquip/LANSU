package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/db"
	"log"
	"time"
)

func (s *Server) seedVerificationTools() {
	for _, tool := range s.verificationTools() {
		bindings := json.RawMessage(`["worker","planner","mainagent","pentest"]`)
		if tool.Spec().Name == "record_finding_verification" || tool.Spec().Name == "read_finding_validation_evidence" {
			bindings = json.RawMessage(`["retester"]`)
		}
		if tool.Spec().Name == "get_finding_validation" {
			bindings = json.RawMessage(`["worker","planner","mainagent","pentest","retester"]`)
		}
		schema, _ := json.Marshal(tool.Spec().Parameters)
		if err := s.m.pg.SeedTool(tool.Spec().Name, tool.Spec().Description, schema, bindings); err != nil {
			log.Printf("[verification] seed: %v", err)
		}
	}
	if !s.m.pg.GetBool("workflow_retester_validation_binding_v1", false) {
		if err := s.m.pg.AddAgentToToolBinding("retester", []string{"submit_finding_validation", "get_finding_validation", "traffic_search", "traffic_get", "traffic_blob", "get_finding_traffic", "bind_finding_traffic", "capture_status"}); err == nil {
			_ = s.m.pg.SetBool("workflow_retester_validation_binding_v1", true)
		}
	}
}
func (s *Server) runVerificationQueue(ctx context.Context) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.startNextVerification(ctx)
		}
	}
}
func (s *Server) startNextVerification(ctx context.Context) {
	if !s.m.pg.GetBool("finding_auto_verification", true) {
		return
	}
	if s.resolveChatAgent(&db.Conversation{AgentKey: db.FindingRetestAgentKey}) == nil {
		return
	}
	agentInfo, err := s.m.pg.GetAgentByKey(db.FindingRetestAgentKey)
	if err != nil || agentInfo == nil || !agentInfo.Enabled {
		return
	}
	for _, key := range []string{"get_finding_retest_context", "get_finding_validation", "read_finding_validation_evidence", "record_finding_verification"} {
		row, err := s.m.pg.GetTool(key)
		if err != nil || row == nil || !row.Enabled || !contains(row.Agents, db.FindingRetestAgentKey) {
			return
		}
	}
	// Interrupted reviews are never promoted on restart.
	_, _ = s.m.pg.Exec(`UPDATE findings f SET verification_state='inconclusive' FROM finding_review_queue q WHERE q.finding_id=f.id AND q.version=f.verification_version AND f.verification_state='evidence_ready' AND q.state='running' AND NOT EXISTS(SELECT 1 FROM finding_retests r WHERE r.conversation_id=q.conversation_id AND r.status IN('pending','running'))`)
	_, _ = s.m.pg.Exec(`UPDATE finding_review_queue q SET state='failed',error='复核已结束或中断，请检查后重新提交',updated_at=now() WHERE q.state='running' AND NOT EXISTS(SELECT 1 FROM finding_retests r WHERE r.conversation_id=q.conversation_id AND r.status IN('pending','running'))`)
	_, _ = s.m.pg.Exec("UPDATE finding_review_queue SET state='pending',error='启动中断后重新排队' WHERE state='starting' AND updated_at<now()-interval '2 minutes'")
	var active int
	if s.m.pg.QueryRow("SELECT count(*) FROM finding_review_queue WHERE state IN ('starting','running')").Scan(&active) != nil || active > 0 {
		return
	}
	var id, version int64
	err = s.m.pg.QueryRowContext(ctx, `UPDATE finding_review_queue SET state='starting',updated_at=now() WHERE finding_id=(SELECT q.finding_id FROM finding_review_queue q JOIN findings f ON f.id=q.finding_id WHERE q.state='pending' AND f.verification_state='evidence_ready' AND q.version=f.verification_version ORDER BY q.updated_at LIMIT 1 FOR UPDATE OF q SKIP LOCKED) RETURNING finding_id,version`).Scan(&id, &version)
	if err != nil {
		return
	}
	blocked := func(message string) {
		s.m.pg.Exec("UPDATE finding_review_queue SET state='blocked',error=$3,updated_at=now() WHERE finding_id=$1 AND version=$2 AND state='starting'", id, version, message)
	}
	finding, err := s.m.pg.GetFinding(id)
	if err != nil || finding == nil || finding.TaskID == nil {
		blocked("原任务不可用")
		return
	}
	if err = s.captureTaskWritable(*finding.TaskID); err != nil {
		blocked(err.Error())
		return
	}
	ev, _ := s.gradeFindingByID(ctx, id)
	if activeSpec, _, gErr := s.activeFindingGrader(); gErr == nil && activeSpec.AutoHoldHighFPRisk && ev != nil && ev.HardBlocked {
		blocked("PreGrader 拦截高疑似误报（待人工确认）：" + ev.SummaryExplanation)
		return
	}
	reviewPrompt := "独立证据复核：先读取 get_finding_validation，逐条 read_finding_validation_evidence 核对正常对照与证明，并核实目标、身份、影响、评级和替代解释。最后只用 record_finding_verification 保存本次审查结论；不调用 report_finding，不默认重新探测或扩大测试范围。材料不足用 inconclusive。"
	if ev != nil {
		reviewPrompt += fmt.Sprintf("\n\n【Inspectable PreGrader 初筛审计提示（得分 %.2f / %s）】%s", ev.Score, ev.Verdict, ev.SummaryExplanation)
	}
	retest, conversation, created, err := s.m.pg.CreateFindingRetest(ctx, id, reviewPrompt, db.FindingRetestOptions{Purpose: "review"})
	if err != nil {
		blocked(err.Error())
		return
	}
	if !created {
		_, _ = s.m.pg.Exec("UPDATE finding_review_queue SET state='pending',error='等待已有复测结束',updated_at=now() WHERE finding_id=$1 AND version=$2 AND state='starting'", id, version)
		return
	}
	result, err := s.m.pg.Exec("UPDATE finding_review_queue SET state='running',conversation_id=$3,updated_at=now() WHERE finding_id=$1 AND version=$2 AND state='starting'", id, version, conversation.ID)
	if err != nil {
		blocked(err.Error())
		return
	}
	changed, _ := result.RowsAffected()
	if changed != 1 {
		s.m.pg.FinishFindingRetest(retest.ID, "stopped", "验证版本已改变")
		return
	}
	key := s.convBusyKey(conversation.ID)
	s.chatMu.Lock()
	s.chatBusy[key] = true
	s.chatMu.Unlock()
	s.runConversation(conversation, retest.InitialMessage(), key)
}
func (s *Server) finishVerificationReview(retestID int64) {
	var id, version, conversationID int64
	var state, status string
	var decision []byte
	err := s.m.pg.QueryRow(`SELECT q.finding_id,q.version,q.conversation_id,q.state,r.status,q.decision FROM finding_review_queue q JOIN finding_retests r ON r.conversation_id=q.conversation_id WHERE r.id=$1`, retestID).Scan(&id, &version, &conversationID, &state, &status, &decision)
	if err != nil || state != "running" {
		return
	}
	if status == "completed" && len(decision) > 0 {
		var review struct {
			Verdict, Reason string
			CounterEvidence string `json:"counter_evidence"`
		}
		if json.Unmarshal(decision, &review) == nil {
			actor := fmt.Sprintf("retester:%d", conversationID)
			if err = s.m.pg.ReviewFindingVerification(context.Background(), id, version, actor, review.Verdict, review.Reason, review.CounterEvidence); err == nil {
				s.onFindingVerificationOutcome(context.Background(), id, review.Verdict, actor)
				return
			}
		}
	}
	message := "复核中断或没有有效结论"
	if err != nil {
		message = err.Error()
	}
	_, _ = s.m.pg.Exec("UPDATE finding_review_queue SET state='failed',error=$3,updated_at=now() WHERE finding_id=$1 AND version=$2 AND state='running'", id, version, message)
	_, _ = s.m.pg.Exec("UPDATE findings SET verification_state='inconclusive' WHERE id=$1 AND verification_version=$2 AND verification_state='evidence_ready'", id, version)
}
