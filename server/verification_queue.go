package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/db"
	"log"
	"strconv"
	"strings"
	"time"
)

const (
	verificationConcurrencyKey     = "finding_verification_concurrency"
	verificationDefaultConcurrency = 3
	verificationMaxConcurrency     = 8
	verificationCandidateScan      = 200

	verificationHostConcurrencyKey     = "finding_verification_host_concurrency"
	verificationDefaultHostConcurrency = 2
	verificationMaxHostConcurrency     = 4

	verificationStreamIdleKey     = "finding_verification_stream_idle_seconds"
	verificationDefaultStreamIdle = 90
	verificationMinStreamIdle     = 30
	verificationMaxStreamIdle     = 240

	verificationFirstByteKey     = "finding_verification_first_byte_seconds"
	verificationDefaultFirstByte = 180
	verificationMinFirstByte     = 30
	verificationMaxFirstByte     = 600

	verificationThinkingLevelKey     = "finding_verification_thinking_level"
	verificationDefaultThinkingLevel = "off"
)

type verificationCandidate struct {
	FindingID, Version int64
	HostKey            string
}

func clampVerificationConcurrency(n int) int {
	if n < 1 {
		return 1
	}
	if n > verificationMaxConcurrency {
		return verificationMaxConcurrency
	}
	return n
}

// verificationIntSetting reads an integer setting clamped to [lo, hi],
// falling back to def when unset or unparsable.
func (s *Server) verificationIntSetting(key string, def, lo, hi int) int {
	value, ok, err := s.m.pg.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return def
	}
	return max(lo, min(n, hi))
}

// verificationHostConcurrency bounds how many reviews may run at once for the
// same host key, so one stalled review cannot hold every same-host finding.
func (s *Server) verificationHostConcurrency() int {
	return s.verificationIntSetting(verificationHostConcurrencyKey, verificationDefaultHostConcurrency, 1, verificationMaxHostConcurrency)
}

// verificationStreamIdle is the per-stream in-stream idle watchdog for
// automatic review sessions; shorter than the global 240s default so a
// transient gateway stall fails fast into the transient-retry path.
func (s *Server) verificationStreamIdle() time.Duration {
	return time.Duration(s.verificationIntSetting(verificationStreamIdleKey, verificationDefaultStreamIdle, verificationMinStreamIdle, verificationMaxStreamIdle)) * time.Second
}

// verificationFirstByte is the review stream's wait for the first model byte;
// kept looser than the in-stream idle cap because a review's first token can
// legitimately take long, while a mid-stream stall should still fail fast.
func (s *Server) verificationFirstByte() time.Duration {
	return time.Duration(s.verificationIntSetting(verificationFirstByteKey, verificationDefaultFirstByte, verificationMinFirstByte, verificationMaxFirstByte)) * time.Second
}

// verificationThinkingLevel caps thinking depth for automatic independent
// evidence reviews (4-turn structured audit) so they do not burn 180s TTFT on
// heavy deep-thinking passes while sharing the upstream gateway with active workers.
func (s *Server) verificationThinkingLevel() string {
	value, ok, err := s.m.pg.GetSetting(verificationThinkingLevelKey)
	if err != nil || !ok {
		return verificationDefaultThinkingLevel
	}
	switch strings.ToLower(strings.TrimSpace(value)) {
	case "off", "low", "medium", "high", "adaptive":
		return strings.ToLower(strings.TrimSpace(value))
	default:
		return verificationDefaultThinkingLevel
	}
}

// effectiveVerificationLimits throttles background review concurrency while
// primary attack tasks are actively running so retesters do not starve main
// workers on shared LLM gateway slots, then restores full limits once idle.
func effectiveVerificationLimits(globalLimit, perHostLimit, activeMainTasks int) (int, int) {
	globalLimit = clampVerificationConcurrency(globalLimit)
	perHostLimit = max(1, min(perHostLimit, verificationMaxHostConcurrency))
	if activeMainTasks > 0 {
		if globalLimit > 2 {
			globalLimit = 2
		}
		if perHostLimit > 1 {
			perHostLimit = 1
		}
	}
	return globalLimit, perHostLimit
}

func (s *Server) verificationConcurrency() int {
	value, ok, err := s.m.pg.GetSetting(verificationConcurrencyKey)
	if err != nil || !ok {
		return verificationDefaultConcurrency
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return verificationDefaultConcurrency
	}
	return clampVerificationConcurrency(n)
}

// selectVerificationCandidates picks up to slots candidates in queue order,
// keeping at most perHost reviews per host key (including already active ones)
// and skipping hosts in defense cooldown.
func selectVerificationCandidates(candidates []verificationCandidate, busy map[string]int, slots, perHost int, cooling func(string) bool, keyOf func(verificationCandidate) string) []verificationCandidate {
	perHost = max(perHost, 1)
	used := make(map[string]int, len(busy))
	for k, v := range busy {
		used[k] = v
	}
	var picked []verificationCandidate
	for _, c := range candidates {
		if len(picked) >= slots {
			break
		}
		if keyOf != nil {
			c.HostKey = keyOf(c)
		}
		if used[c.HostKey] >= perHost || (cooling != nil && cooling(c.HostKey)) {
			continue
		}
		used[c.HostKey]++
		picked = append(picked, c)
	}
	return picked
}

func (s *Server) seedVerificationTools() {
	for _, tool := range append(s.verificationTools(), s.findingReprobeTool()) {
		bindings := json.RawMessage(`["worker","planner","mainagent","pentest"]`)
		if tool.Spec().Name == "record_finding_verification" || tool.Spec().Name == "read_finding_validation_evidence" || tool.Spec().Name == findingReprobeToolName {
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
	// Guard with a 30s grace period after finished_at so a concurrently finishing
	// finishRetest -> finishVerificationReview transition cannot be overwritten to failed/inconclusive.
	_, _ = s.m.pg.Exec(`UPDATE findings f SET verification_state='inconclusive' FROM finding_review_queue q WHERE q.finding_id=f.id AND q.version=f.verification_version AND f.verification_state='evidence_ready' AND q.state='running' AND NOT EXISTS(SELECT 1 FROM finding_retests r WHERE r.conversation_id=q.conversation_id AND (r.status IN('pending','running') OR (r.finished_at IS NOT NULL AND r.finished_at > now() - interval '30 seconds')))`)
	_, _ = s.m.pg.Exec(`UPDATE finding_review_queue q SET state='failed',error='复核已结束或中断，请检查后重新提交',updated_at=now() WHERE q.state='running' AND NOT EXISTS(SELECT 1 FROM finding_retests r WHERE r.conversation_id=q.conversation_id AND (r.status IN('pending','running') OR (r.finished_at IS NOT NULL AND r.finished_at > now() - interval '30 seconds')))`)
	_, _ = s.m.pg.Exec("UPDATE finding_review_queue SET state='pending',reprobe_count=0,reprobe=NULL,error='启动中断后重新排队' WHERE state='starting' AND updated_at<now()-interval '2 minutes'")
	activeMainTasks := 0
	if s.engine != nil {
		activeMainTasks = s.runningTaskCount("")
	}
	limit, perHost := effectiveVerificationLimits(s.verificationConcurrency(), s.verificationHostConcurrency(), activeMainTasks)
	busy := map[string]int{}
	active := 0
	rows, err := s.m.pg.QueryContext(ctx, "SELECT host_key FROM finding_review_queue WHERE state IN ('starting','running')")
	if err != nil {
		return
	}
	for rows.Next() {
		var key string
		if rows.Scan(&key) == nil {
			active++
			if key != "" {
				busy[key]++
			}
		}
	}
	rows.Close()
	if active >= limit {
		return
	}
	rows, err = s.m.pg.QueryContext(ctx, `SELECT q.finding_id,q.version FROM finding_review_queue q JOIN findings f ON f.id=q.finding_id WHERE q.state='pending' AND f.verification_state='evidence_ready' AND q.version=f.verification_version AND (q.next_attempt_at IS NULL OR q.next_attempt_at<=now()) ORDER BY q.updated_at LIMIT $1`, verificationCandidateScan)
	if err != nil {
		return
	}
	var candidates []verificationCandidate
	for rows.Next() {
		var c verificationCandidate
		if rows.Scan(&c.FindingID, &c.Version) == nil {
			candidates = append(candidates, c)
		}
	}
	rows.Close()
	keyOf := func(c verificationCandidate) string {
		f, _ := s.m.pg.GetFinding(c.FindingID)
		var taskID *int64
		host := ""
		if f != nil {
			taskID = f.TaskID
			host = s.findingTargetHost(ctx, f)
		}
		return verificationHostKey(host, taskID, c.FindingID)
	}
	cooling := func(key string) bool {
		host, ok := strings.CutPrefix(key, "host:")
		return ok && s.defenseGuard != nil && s.defenseGuard.HostCooldownRemaining(host) > 0
	}
	for _, c := range selectVerificationCandidates(candidates, busy, limit-active, perHost, cooling, keyOf) {
		s.startVerification(ctx, c)
	}
}

func (s *Server) startVerification(ctx context.Context, c verificationCandidate) {
	var id, version int64
	err := s.m.pg.QueryRowContext(ctx, `UPDATE finding_review_queue SET state='starting',host_key=$3,updated_at=now() WHERE finding_id=(SELECT q.finding_id FROM finding_review_queue q JOIN findings f ON f.id=q.finding_id WHERE q.finding_id=$1 AND q.version=$2 AND q.state='pending' AND f.verification_state='evidence_ready' AND q.version=f.verification_version AND (q.next_attempt_at IS NULL OR q.next_attempt_at<=now()) FOR UPDATE OF q SKIP LOCKED) RETURNING finding_id,version`, c.FindingID, c.Version, c.HostKey).Scan(&id, &version)
	if err != nil {
		return
	}
	blocked := func(message string) {
		s.m.pg.Exec("UPDATE finding_review_queue SET state='blocked',error=$3,updated_at=now() WHERE finding_id=$1 AND version=$2 AND state='starting'", id, version, message)
		s.notifyFindingReviewProgress(ctx, id)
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
	if s.isFlagFastTrackTask(*finding.TaskID, "", "") {
		_, _ = s.m.pg.Exec("UPDATE finding_review_queue SET state='skipped',error='Flag/TSecBench 极速验收模式已跳过自动 retester 二次复测',updated_at=now() WHERE finding_id=$1 AND version=$2 AND state='starting'", id, version)
		s.notifyTaskValidationProgress(ctx, *finding.TaskID)
		log.Printf("[fast-track] skip automatic retester for finding #%d (task #%d)", id, *finding.TaskID)
		return
	}
	ev, _ := s.gradeFindingByID(ctx, id)
	if activeSpec, _, gErr := s.activeFindingGrader(); gErr == nil && activeSpec.AutoHoldHighFPRisk && ev != nil && ev.HardBlocked {
		blocked("PreGrader 拦截高疑似误报（待人工确认）：" + ev.SummaryExplanation)
		return
	}
	reviewPrompt := "独立证据复核：先读取 get_finding_validation，逐条 read_finding_validation_evidence 核对正常对照与证明，并核实目标、身份、影响、评级和替代解释。最后只用 record_finding_verification 保存本次审查结论；不调用 report_finding，不默认重新探测或扩大测试范围。材料不足用 inconclusive。唯一例外：若仅差一条独立只读读回或对照基线，可调用一次 " + findingReprobeToolName + "（原 host、原资产门禁、只读白名单内），仍须独立 baseline 与反证，否则 inconclusive。"
	if ev != nil {
		reviewPrompt += fmt.Sprintf("\n\n【Inspectable PreGrader 初筛审计提示（得分 %.2f / %s）】%s", ev.Score, ev.Verdict, trimReviewText(ev.SummaryExplanation, reviewPreGraderRunes))
	}
	retest, conversation, created, err := s.m.pg.CreateFindingRetest(ctx, id, reviewPrompt, db.FindingRetestOptions{Purpose: "review"})
	if err != nil {
		blocked(err.Error())
		return
	}
	if !created {
		_, _ = s.m.pg.Exec("UPDATE finding_review_queue SET state='pending',reprobe_count=0,reprobe=NULL,error='等待已有复测结束',updated_at=now() WHERE finding_id=$1 AND version=$2 AND state='starting'", id, version)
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
	var state, status, retestError string
	var transientRetries int
	var decision []byte
	err := s.m.pg.QueryRow(`SELECT q.finding_id,q.version,q.conversation_id,q.state,r.status,r.error,q.transient_retries,q.decision FROM finding_review_queue q JOIN finding_retests r ON r.conversation_id=q.conversation_id WHERE r.id=$1`, retestID).Scan(&id, &version, &conversationID, &state, &status, &retestError, &transientRetries, &decision)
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
				s.notifyFindingReviewProgress(context.Background(), id)
				return
			}
		}
	}
	// A run that ended only because the model gateway failed transiently has
	// produced no review at all. Requeue the same evidence version with backoff
	// instead of sealing it inconclusive; the rerun passes every gate again.
	if err == nil && status == "failed" && isTransientVerificationFailure(retestError) && transientRetries < s.verificationTransientRetries() {
		delay := verificationRetryBackoff(transientRetries + 1)
		message := fmt.Sprintf("模型网关瞬态故障，%s 后自动重试复核（%d/%d）：%s", delay, transientRetries+1, s.verificationTransientRetries(), truncateVerificationError(retestError))
		result, rErr := s.m.pg.Exec(`UPDATE finding_review_queue SET state='pending',conversation_id=NULL,decision=NULL,read_indices='[]',read_ranges='{}',reprobe_count=0,reprobe=NULL,transient_retries=transient_retries+1,next_attempt_at=now()+make_interval(secs=>$3),error=$4,updated_at=now() WHERE finding_id=$1 AND version=$2 AND state='running'`, id, version, delay.Seconds(), message)
		if rErr == nil {
			if n, _ := result.RowsAffected(); n == 1 {
				log.Printf("[verification] finding #%d v%d transient review failure, retry %d in %s: %s", id, version, transientRetries+1, delay, retestError)
				s.notifyFindingReviewProgress(context.Background(), id)
				return
			}
		}
	}
	message := "复核中断或没有有效结论"
	if err != nil {
		message = err.Error()
	} else if status == "failed" && isTransientVerificationFailure(retestError) {
		message = fmt.Sprintf("模型网关瞬态故障，已重试 %d 次仍失败：%s", transientRetries, truncateVerificationError(retestError))
	}
	_, _ = s.m.pg.Exec("UPDATE finding_review_queue SET state='failed',error=$3,updated_at=now() WHERE finding_id=$1 AND version=$2 AND state='running'", id, version, message)
	_, _ = s.m.pg.Exec("UPDATE findings SET verification_state='inconclusive' WHERE id=$1 AND verification_version=$2 AND verification_state='evidence_ready'", id, version)
	s.notifyFindingReviewProgress(context.Background(), id)
}

const (
	verificationTransientRetriesKey     = "finding_verification_transient_retries"
	verificationDefaultTransientRetries = 2
	verificationMaxTransientRetries     = 5
	verificationRetryBaseDelay          = 30 * time.Second
	verificationRetryMaxDelay           = 5 * time.Minute
)

func (s *Server) verificationTransientRetries() int {
	value, ok, err := s.m.pg.GetSetting(verificationTransientRetriesKey)
	if err != nil || !ok {
		return verificationDefaultTransientRetries
	}
	n, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil {
		return verificationDefaultTransientRetries
	}
	return max(0, min(n, verificationMaxTransientRetries))
}

// verificationRetryBackoff doubles from 30s per attempt, capped at 5 minutes.
func verificationRetryBackoff(attempt int) time.Duration {
	if attempt < 1 {
		attempt = 1
	}
	delay := verificationRetryBaseDelay << min(attempt-1, 8)
	return min(delay, verificationRetryMaxDelay)
}

// isTransientVerificationFailure recognises upstream model/gateway failures
// (rate limits, 5xx, stream watchdog timeouts, dropped connections) in a
// sealed review error. Agent outcomes, missing verdicts, gate refusals and
// user stops never match, so they keep their existing terminal handling.
func isTransientVerificationFailure(message string) bool {
	m := strings.ToLower(message)
	if m == "" {
		return false
	}
	for _, status := range []string{"408", "429", "500", "502", "503", "504", "520", "521", "522", "523", "524", "529"} {
		if strings.Contains(m, "model http "+status) {
			return true
		}
	}
	for _, signal := range []string{
		"service temporarily unavailable", "service unavailable", "bad gateway", "gateway timeout",
		"too many requests", "rate limit", "overloaded",
		"scheduler admission timeout", "admission timeout", "upstream stream error",
		"queue timeout", "capacity exceeded",
		"llm stream idle timeout", "llm stream first-byte timeout", "llm stream max duration",
		"context deadline exceeded", "connection reset", "connection refused",
		"server closed idle connection", "unexpected eof", "tls handshake timeout", "i/o timeout",
		"connection timed out",
	} {
		if strings.Contains(m, signal) {
			return true
		}
	}
	// A connection closed before any response surfaces as a bare io.EOF,
	// e.g. `Post "https://gw/v1/chat/completions": EOF`.
	return m == "eof" || strings.HasSuffix(m, ": eof")
}

func truncateVerificationError(message string) string {
	if runes := []rune(strings.TrimSpace(message)); len(runes) > 300 {
		return string(runes[:300]) + "…"
	}
	return strings.TrimSpace(message)
}
