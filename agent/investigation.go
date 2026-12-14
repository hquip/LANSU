package agent

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"lansu/db"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
	"xbai/llm"
	session "xbai/session"
	actool "xbai/tool"
)

const investigationGuidance = `
【深入验证与完成验收】
当前意图仍是授权边界，但同一意图内要沿真实业务链深入，不以指纹、报错、一次响应或命中规则作为结论。
hypotheses针对本意图实际要核对的问题，不固定等同于漏洞假设。纯材料分析或文件交接意图核对真实来源、数据流、文件和消费者；不扩展为目标探测。仅属于范围外且不影响本意图验收的未知写入限制，不凭空增加未决条件；目标内缺口仍须解决或记录continue/blocked。真正的漏洞验证继续要求正常对照、替代解释和实际效果证据。
先说明功能服务谁、正常流程是什么、输入由哪个消费者使用、权限/数据/状态在哪个边界变化。按已保存的功能和 case 资料建立可被证伪的假设，再做能区分“正常功能/环境故障/真实边界问题”的对照。
对异常应检查正常对照、身份/资源归属、前置状态、实际效果及替代解释；沿真实产出判断下一步，禁止假想尚未取得的前置。不为凑深度增加无效请求，更不能扩大授权范围或自动重放状态未知的业务操作。
结束前将独立的record_fact等写回合并在同一轮；随后调用 get_investigation_progress 读取实际工具证据引用，再调用 save_investigation_progress。已收取工具中content_complete=true的完整工作包可直接使用，不为验收重复读取同一文件。hypotheses必须使用question/expected/observed/alternative_explanation/verdict/evidence_ids/control_evidence_ids字段；verdict仅supported/refuted/inconclusive，criteria_results的criterion_index从0开始：
status先按内容判定：有blocker→blocked；有unresolved、verdict=inconclusive或criteria outcome=unresolved→continue；全部解决才complete。complete提交不带unresolved/next_action/blocker等未决字段，也不写“无”。
- complete：业务目的、正常行为、边界明确；每个假设有观察、正常对照、替代解释及实际证据引用，且无未决问题。逐项填写 criteria_results 回应当前 completion_criteria，不可遗漏或用无关浅测替代。它仅表示本意图验证结束，不确认漏洞或目标安全。
- continue：仍有未决问题，记录下一步、预期观察。下一步必须属于当前意图；跨意图线索用 record_fact/research_* 留给规划者。
- blocked：写明阻塞和恢复条件，不能把缺权限、缺身份或连接失败写成阴性结论。
预算收尾只保存已知进度，不启动新探测。系统仅对有实际进展的同一意图有限续跑；相同结果或达到次数上限后交回规划者。`

type investigationRun struct {
	mu          sync.Mutex
	runID       string
	previous    *db.InvestigationProgress
	evidence    map[string]db.InvestigationEvidence
	order       []string
	inputs      map[string][]byte
	criteria    []string
	review      *db.InvestigationProgress
	save        func(context.Context, db.InvestigationProgress) error
	nudges      int
	failedPaths []string
	inner       session.HookRunner
}

func newInvestigationRun(state db.IntentInvestigation, save func(context.Context, db.InvestigationProgress) error) *investigationRun {
	r := &investigationRun{runID: state.RunID, previous: state.Progress, save: save, evidence: map[string]db.InvestigationEvidence{}, inputs: map[string][]byte{}}
	if state.Progress != nil {
		for _, e := range state.Progress.Evidence {
			r.evidence[e.ID] = e
			r.order = append(r.order, e.ID)
		}
		r.failedPaths = append(r.failedPaths, state.Progress.FailedPaths...)
	}
	return r
}

// recordFailedPaths merges newly distilled dead ends (newest-first) into the
// run's handoff set, deduplicating and capping it so failed_paths stays small. Called
// at wrap-up/finish so the field is filled deterministically even when a
// budget-exhausted worker never gets to summarize them itself.
func (r *investigationRun) recordFailedPaths(paths []string) {
	if len(paths) == 0 {
		return
	}
	const maxFailedPaths = 8
	r.mu.Lock()
	defer r.mu.Unlock()
	// Newest first: this run's dead ends lead, older checkpoint entries follow,
	// so readers that take only a prefix still see the latest failures.
	merged := make([]string, 0, maxFailedPaths)
	seen := map[string]struct{}{}
	for _, p := range append(append([]string(nil), paths...), r.failedPaths...) {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		merged = append(merged, p)
		if len(merged) >= maxFailedPaths {
			break
		}
	}
	r.failedPaths = merged
}

func investigationToolSeeds() []actool.Tool {
	return newInvestigationRun(db.IntentInvestigation{}, nil).tools()
}
func (r *investigationRun) tools() []actool.Tool {
	const evidenceIDDesc = "证据ID，格式ev_加20位十六进制(如ev_0123456789abcdef0123)，只取get_investigation_progress返回的evidence[].id，不附工具名"
	hypothesis := obj(map[string]any{"question": str("待验证的业务/权限/数据流假设"), "expected": str("正常行为或对照预期"), "observed": str("实际观察"), "alternative_explanation": str("正常功能、环境和前置条件等替代解释如何被区分"), "verdict": map[string]any{"type": "string", "enum": []string{"supported", "refuted", "inconclusive"}}, "evidence_ids": map[string]any{"type": "array", "description": "status=complete时必填；continue/blocked可为[]", "items": str(evidenceIDDesc)}, "control_evidence_ids": map[string]any{"type": "array", "description": "status=complete时必填正常对照；同一实际结果可同时包含对照与问题分支", "items": str(evidenceIDDesc)}}, "question", "expected", "observed", "alternative_explanation", "verdict")
	fields := map[string]any{"status": map[string]any{"type": "string", "enum": []string{"complete", "continue", "blocked"}, "description": "先按内容判定：有blocker→blocked；有unresolved/inconclusive/未met的criteria→continue；全部解决才complete。complete需business_purpose/normal_behavior/security_boundary/hypotheses(含evidence_ids与control_evidence_ids)且不带未决字段；continue需unresolved/next_action/expected_observation；blocked需blocker/resume_condition"}, "summary": str("当前结论与边界"), "business_purpose": str("业务功能的目的与消费者"), "normal_behavior": str("正常流程、资源归属和前置条件"), "security_boundary": str("正在验证的权限/输入/状态边界；纯信息收集明确尚未评估安全性"), "hypotheses": map[string]any{"type": "array", "maxItems": 8, "items": hypothesis}, "unresolved": map[string]any{"type": "array", "maxItems": 12, "description": "仅status=continue填写；complete时省略或[]，不要写“无”", "items": str("尚未解决的问题")}, "next_action": str("status=continue必填：当前意图内下一项可执行验证；不扩大范围；complete时省略"), "expected_observation": str("status=continue必填：什么实际观察会确认或推翻下一步假设；complete时省略"), "blocker": str("仅status=blocked填写：真实阻塞；complete时省略"), "resume_condition": str("仅status=blocked填写：恢复验证所需条件")}
	fields["criteria_results"] = map[string]any{"type": "array", "maxItems": 8, "items": obj(map[string]any{"criterion_index": map[string]any{"type": "integer", "minimum": 0, "maximum": 7}, "observed": str("当前意图此项完成条件的实际验证结果"), "outcome": map[string]any{"type": "string", "enum": []string{"met", "unresolved"}, "description": "有任一unresolved时status必须为continue或blocked"}, "evidence_ids": map[string]any{"type": "array", "description": "status=complete时必填", "items": str(evidenceIDDesc)}}, "criterion_index", "observed", "outcome")}
	schema := obj(fields, "status", "summary")
	schema["additionalProperties"] = false
	hypothesis["additionalProperties"] = false
	fields["criteria_results"].(map[string]any)["items"].(map[string]any)["additionalProperties"] = false
	return []actool.Tool{
		readTool("get_investigation_progress", "读取当前意图的业务验证进度、前次检查点和实际工具证据 ID。证据引用仅供过程验收，不表示漏洞已确认。", obj(map[string]any{"offset": intp("从最新证据起的分页偏移，默认0"), "limit": intp("1..16，默认12")}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			if r.runID == "" {
				return actool.Errorf("需要正在执行的任务意图上下文"), nil
			}
			var args struct{ Offset, Limit int }
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("invalid progress query"), nil
			}
			if args.Limit == 0 {
				args.Limit = 12
			}
			if args.Offset < 0 || args.Limit < 1 || args.Limit > 16 {
				return actool.Errorf("invalid progress pagination"), nil
			}
			r.mu.Lock()
			defer r.mu.Unlock()
			items := []db.InvestigationEvidence{}
			for i := len(r.order) - 1 - args.Offset; i >= 0 && len(items) < args.Limit; i-- {
				items = append(items, r.evidence[r.order[i]])
			}
			// Only the public input fields belong in this fillable template. Native
			// validation flags, evidence snapshots and run IDs remain server-owned.
			criteriaTemplate := []map[string]any{}
			for i := range r.criteria {
				criteriaTemplate = append(criteriaTemplate, map[string]any{"criterion_index": i, "observed": "", "outcome": "", "evidence_ids": []string{}})
			}
			criteriaNote := "criteria_results只对应当前意图completion_criteria；不能把任务级验收或文字总结自行转换为索引。"
			if len(r.criteria) == 0 {
				criteriaNote += "当前为0项，criteria_results必须为[]；仍需填写hypotheses及真实证据。"
			}
			publicTemplate := map[string]any{"status": "", "summary": "", "business_purpose": "", "normal_behavior": "", "security_boundary": "", "hypotheses": []map[string]any{{"question": "", "expected": "", "observed": "", "alternative_explanation": "", "verdict": "", "evidence_ids": []string{}, "control_evidence_ids": []string{}}}, "criteria_results": criteriaTemplate}
			body, _ := json.Marshal(map[string]any{"run_id": r.runID, "completion_criteria": r.criteria, "completion_criteria_count": len(r.criteria), "criteria_note": criteriaNote, "previous": compactInvestigationProgress(r.previous), "current": compactInvestigationProgress(r.review), "evidence": items, "total_evidence": len(r.order), "offset": args.Offset, "returned": len(items), "submission_template": publicTemplate, "status_rule": progressStatusRule, "template_note": "模板仅示例字段；必须填真实观察、边界、实际evidence[].id并按事实选verdict。无法完成时改为continue或blocked并填写相应必需字段；不能原样提交空模板。", "submission_contract": map[string]any{"complete_fields": []string{"status", "summary", "business_purpose", "normal_behavior", "security_boundary", "hypotheses"}, "hypothesis_fields": []string{"question", "expected", "observed", "alternative_explanation", "verdict", "evidence_ids", "control_evidence_ids"}, "verdict_values": []string{"supported", "refuted", "inconclusive"}, "criterion_index_base": 0, "evidence_note": "只引用实际返回的evidence[].id；正常对照与问题分支可来自同一实际工具结果，但需说明观察"}, "verification_note": "真实工具结果引用不代替漏洞独立复核"})
			return actool.Text(string(body)), nil
		}),
		r.progressSubmissionTool(schema),
	}
}
func investigationRelevantTool(name string) bool {
	switch name {
	case "get_investigation_progress", "save_investigation_progress",
		"record_fact", "record_intelligence", "record_loot", "insert_assets", "report_finding",
		"ack_agent_task_feedback", "record_reflection", "submit_finding_validation",
		"verify_claim_fresh_eye", "publish_capability",
		"list_findings", "list_assets", "node_detail", "world_model_summary",
		"TodoWrite", "TodoRead", "Skill", "SearchExtraTools":
		return false
	}
	return !strings.HasPrefix(name, "research_save_")
}
func (r *investigationRun) record(name string, input, result []byte, isErr bool) {
	if isErr || !investigationRelevantTool(name) {
		return
	}
	lower := strings.ToLower(string(result))
	if len(bytes.TrimSpace(result)) == 0 || strings.Contains(lower, "process running with session id") || strings.Contains(lower, "background task started") {
		return
	}
	var object any
	if json.Unmarshal(input, &object) == nil {
		input, _ = json.Marshal(object)
	}
	hash := sha256.New()
	hash.Write([]byte(name))
	hash.Write([]byte{0})
	hash.Write(input)
	hash.Write([]byte{0})
	hash.Write(result)
	digest := hex.EncodeToString(hash.Sum(nil))
	id := "ev_" + digest[:20]
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, ok := r.evidence[id]; ok {
		return
	}
	if len(r.order) >= 64 {
		delete(r.evidence, r.order[0])
		r.order = r.order[1:]
	}
	r.evidence[id] = db.InvestigationEvidence{ID: id, Tool: name, Digest: digest}
	r.order = append(r.order, id)
}
func (r *investigationRun) observeActivity(a db.Activity) {
	if a.Kind == "tool_use" {
		r.mu.Lock()
		r.inputs[a.ToolUseID] = []byte(a.Detail)
		r.mu.Unlock()
		return
	}
	if a.Kind != "tool_result" {
		return
	}
	r.mu.Lock()
	input := append([]byte{}, r.inputs[a.ToolUseID]...)
	delete(r.inputs, a.ToolUseID)
	r.mu.Unlock()
	if a.IsError || !investigationRelevantTool(a.Tool) {
		return
	}
	if len(input) == 0 {
		return
	}
	r.record(a.Tool, input, []byte(a.Detail), false)
	var object any
	if json.Unmarshal(input, &object) == nil {
		input, _ = json.Marshal(object)
	}
	hash := sha256.New()
	hash.Write([]byte(a.Tool))
	hash.Write([]byte{0})
	hash.Write(input)
	hash.Write([]byte{0})
	hash.Write([]byte(a.Detail))
	id := "ev_" + hex.EncodeToString(hash.Sum(nil))[:20]
	r.mu.Lock()
	if evidence, ok := r.evidence[id]; ok {
		evidence.ToolUseID = a.ToolUseID
		r.evidence[id] = evidence
	}
	r.mu.Unlock()
}

// seedHistory restores actual paired results from this intent's own transcript.
// User text and assistant claims are never evidence; failed results remain excluded.
func (r *investigationRun) seedHistory(messages []llm.ChatMessage) {
	names := map[string]string{}
	for _, message := range llm.ExpandMessages(messages) {
		if message.Role == llm.RoleAssistant {
			for _, call := range message.ToolCalls {
				names[call.ID] = call.Name
				r.observeActivity(db.Activity{Kind: "tool_use", Tool: call.Name, ToolUseID: call.ID, Detail: call.Arguments})
			}
		}
		if message.Role != llm.RoleTool {
			continue
		}
		failed := strings.HasPrefix(message.Content, "error:") || strings.HasPrefix(message.Content, "blocked:")
		for _, result := range message.Results {
			if result.ID == message.ToolCallID && result.Error {
				failed = true
			}
		}
		r.mu.Lock()
		_, present := r.inputs[message.ToolCallID]
		r.mu.Unlock()
		if !present {
			continue
		}
		// Locate the paired tool name without accepting any name from tool output.
		name := names[message.ToolCallID]
		if name != "" {
			r.observeActivity(db.Activity{Kind: "tool_result", Tool: name, ToolUseID: message.ToolCallID, Detail: message.Content, IsError: failed})
		}
	}
}
func (r *investigationRun) fingerprint() string {
	ids := append([]string{}, r.order...)
	sort.Strings(ids)
	digest := sha256.Sum256([]byte(strings.Join(ids, "\n")))
	return hex.EncodeToString(digest[:])
}
func (r *investigationRun) submit(ctx context.Context, raw json.RawMessage) (db.InvestigationProgress, error) {
	value, _, err := r.submitChecked(ctx, raw)
	return value, err
}
func (r *investigationRun) submitChecked(ctx context.Context, raw json.RawMessage) (db.InvestigationProgress, *progressStatusAdjustment, error) {
	var value db.InvestigationProgress
	if r.runID == "" || r.save == nil {
		return value, nil, errors.New("需要当前意图上下文")
	}
	if len(raw) > 32768 {
		return value, nil, errors.New("进度记录超过大小预算")
	}
	normalized, err := normalizeProgressInput(raw)
	if err != nil {
		return value, nil, err
	}
	decoder := json.NewDecoder(bytes.NewReader(normalized))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return value, nil, progressDecodeIssue(err)
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.normalizeSubmittedProgress(&value)
	adjustment := r.reconcileCompleteStatus(&value)
	if err := r.validateProgress(value); err != nil {
		return value, nil, err
	}
	// Dedupe only after validation so reported indexes match the submission.
	for i := range value.Hypotheses {
		value.Hypotheses[i].EvidenceIDs = dedupeProgressIDs(value.Hypotheses[i].EvidenceIDs)
		value.Hypotheses[i].ControlEvidenceIDs = dedupeProgressIDs(value.Hypotheses[i].ControlEvidenceIDs)
	}
	for i := range value.CriteriaResults {
		value.CriteriaResults[i].EvidenceIDs = dedupeProgressIDs(value.CriteriaResults[i].EvidenceIDs)
	}
	value.Evidence = make([]db.InvestigationEvidence, 0, len(r.order))
	for _, id := range r.order {
		value.Evidence = append(value.Evidence, r.evidence[id])
	}
	value.RunID = r.runID
	value.FailedPaths = append([]string(nil), r.failedPaths...)
	value.Validated = true
	value.Fingerprint = r.fingerprint()
	value.UpdatedAt = time.Now().UTC()
	if err := r.save(ctx, value); err != nil {
		return value, nil, &progressPersistenceError{err: err}
	}
	r.review = &value
	return value, adjustment, nil
}
func (r *investigationRun) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if r.inner != nil {
		return r.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}
func (r *investigationRun) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if r.inner != nil {
		r.inner.PostToolUse(ctx, name, input, result, isErr)
	}
	if session.InChildSubagent(ctx) {
		return
	}
	var text string
	if json.Unmarshal(result, &text) == nil {
		result = []byte(text)
	}
	r.record(name, input, result, isErr)
}
func (r *investigationRun) validReview() bool {
	return r.review != nil && r.review.Validated && r.review.RunID == r.runID && r.review.Fingerprint == r.fingerprint()
}
func (r *investigationRun) Stop(ctx context.Context, messages []llm.ChatMessage) (bool, []string, string) {
	if r.inner != nil {
		prevent, blocking, msg := r.inner.Stop(ctx, messages)
		if prevent || len(blocking) > 0 {
			return prevent, blocking, msg
		}
	}
	if session.InSettlement(ctx) || session.InChildSubagent(ctx) || ctx.Err() != nil {
		return false, nil, ""
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.validReview() || r.nudges >= 2 {
		return false, nil, ""
	}
	r.nudges++
	return false, []string{"【深入验证验收】本轮尚无有效进度复核。先 get_investigation_progress 核对实际工具结果，结合业务正常流程、权限/数据流边界、对照和替代解释继续验证。完成才保存 complete；仍有问题保存 continue+下一步/预期，条件不足保存 blocked+恢复条件。不要为凑调用重复请求或扩大范围。"}, ""
}
func (r *investigationRun) finish(ctx context.Context, reason session.TerminalReason) (*db.InvestigationProgress, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if ctx.Err() != nil {
		r.saveFailedPathsDetached(ctx)
	}
	if r.validReview() {
		copy := *r.review
		copy.FailedPaths = append([]string(nil), r.failedPaths...)
		if r.save != nil && ctx.Err() == nil && !slices.Equal(copy.FailedPaths, r.review.FailedPaths) {
			if err := r.save(ctx, copy); err != nil {
				return &copy, err
			}
		}
		return &copy, nil
	}
	value := db.InvestigationProgress{RunID: r.runID, Status: "continue", Summary: "本轮未通过深入验证完成验收", Unresolved: []string{"需核对业务正常行为、对照与替代解释，补齐进度复核"}, NextAction: "读取已有执行结果与检查点，按当前意图补齐验证计划；不要盲目重放请求", ExpectedObservation: "取得能区分正常功能、环境故障和真实边界问题的证据", Validated: false, Fingerprint: r.fingerprint(), UpdatedAt: time.Now().UTC()}
	value.FailedPaths = append([]string(nil), r.failedPaths...)
	for _, id := range r.order {
		value.Evidence = append(value.Evidence, r.evidence[id])
	}
	base := r.review
	if base == nil {
		base = r.previous
	}
	if base != nil {
		// The previous concrete questions remain authoritative until explicitly
		// answered; a timeout or a later tool result must never replace them.
		value = *base
		value.RunID = r.runID
		value.Validated = false
		value.ReviewRequired = true
		value.UpdatedAt = time.Now().UTC()
		value.Fingerprint = r.fingerprint()
		value.Evidence = nil
		for _, id := range r.order {
			value.Evidence = append(value.Evidence, r.evidence[id])
		}
		value.FailedPaths = append([]string(nil), r.failedPaths...)
		value.Summary = base.Summary + "；本轮结果需重新复核，原问题和计划保留"
		if value.Status != "blocked" {
			value.Status = "continue"
		}
		if len(value.Unresolved) == 0 {
			value.Unresolved = []string{"核对本轮新增结果与原结论是否一致"}
		}
		if value.NextAction == "" {
			value.NextAction = "先核对本轮新增结果，再决定原计划是否仍需执行；不要直接重放"
		}
	}
	if r.save != nil && ctx.Err() == nil {
		if err := r.save(ctx, value); err != nil {
			return &value, err
		}
	}
	return &value, nil
}

// saveFailedPathsDetached runs when the run's context was cancelled (pause,
// planner kill, shutdown) and finish therefore skips the normal checkpoint. It
// writes back only the newly distilled failed_paths onto the last checkpoint
// with a short detached context, so the handoff survives a pause without
// replacing the progress the run never got to review. Best effort: a run that
// is no longer running simply conflicts and is ignored. Caller holds r.mu.
func (r *investigationRun) saveFailedPathsDetached(ctx context.Context) {
	if r.save == nil || len(r.failedPaths) == 0 {
		return
	}
	base := r.review
	if base == nil {
		base = r.previous
	}
	patch := db.InvestigationProgress{Status: "continue", Summary: "本轮被中断，仅记录失败路径供续跑参考"}
	if base != nil {
		if slices.Equal(base.FailedPaths, r.failedPaths) {
			return
		}
		patch = *base
	}
	patch.RunID = r.runID
	patch.FailedPaths = append([]string(nil), r.failedPaths...)
	patch.UpdatedAt = time.Now().UTC()
	saveCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	defer cancel()
	_ = r.save(saveCtx, patch)
}

// investigationIntentSchema keeps batch planning as explicit as single intents.
func investigationIntentSchema() map[string]any {
	return obj(map[string]any{
		"summary": str("当前方向、业务问题和验证目的"), "priority": intp("优先级1..10"),
		"work_key":         str("稳定工作标识，重试复用；新一轮工作使用新标识"),
		"depends_on":       map[string]any{"type": "array", "maxItems": 8, "items": idp("本任务前置意图ID"), "description": "全部完成才可领取；独立工作使用[]"},
		"asset_ids":        map[string]any{"type": "array", "items": idp("当前已授权资产")},
		"parent_ids":       map[string]any{"type": "array", "items": idp("已有事实/发现")},
		"business_purpose": str("功能目的和消费者"), "normal_behavior": str("正常流程和资源归属"),
		"security_boundary": str("待验证的权限/数据流/状态边界"), "hypothesis": str("可证伪假设"),
		"falsification_condition": str("证伪早停条件：若实测出现何种结果则立即判定本假设不成立并停步写回，避免空转"),
		"expected_gain":           map[string]any{"type": "number", "minimum": 0.1, "maximum": 1.0, "description": "预期信息增益 0.1-1.0（默认 0.5）；用于 VOI 排序"},
		"verification_plan":       map[string]any{"type": "array", "maxItems": 8, "items": str("正常对照、验证及替代解释")},
		"completion_criteria":     map[string]any{"type": "array", "maxItems": 8, "items": str("可核对的完成证据")},
	}, "summary")
}

const plannerInvestigationGuidance = `
【业务深入验证调度】
每轮先核对 research_pending 的全量 summary 与分页，必要时用 research_list_pending(next_cursor) 读完待决事项；不能拿 recent_done_intents 或冷摘要当作全部未结链。空页不等于清零，应区分 active/handed_off、attention/awaiting_reconciliation、waiting/deferred。
达到续跑上限或缺新证据的事项仍在未结清单中。需要接管时优先 research_dispatch_pending(action=handoff,new_intent=业务验证计划,fact_ids/evidence_ids=真实输入,reason=输入消费契约)，原子创建并交接，避免先创建的意图被提前领走。已有接管者在执行时等待，不重复派发；接管完成后读取真实产出，再对来源意图 resume 接收结果，case/chain 仍须用原账本接口核对更新。
任务结束前全部未结事项必须有结果或明确处置。真实缺条件用 ack_blocked 写恢复条件；确实不在本次继续范围用 defer 写理由，保留记录。运行中的意图先用既有停止入口，不能静默取消；业务恢复和计费事项不能用 defer 跳过。
“跑过几条命令/命中指纹/出现报错/单次异常”不是验证完成。派发前明确 business_purpose、normal_behavior、security_boundary、hypothesis、verification_plan、completion_criteria：功能服务谁、输入由哪个消费者处理、身份/资源归属和前置状态、需要证明或推翻什么、对照如何区分替代解释。已有功能和 case 资料先读再复用，不重做业务地图。
重点审阅 recent_done_intents.investigation。只有 complete 且 validated=true 表示本意图通过过程验收，仍不证明漏洞成立；旧 done 也必须看实际证据。continue 追 unresolved/next_action/expected_observation；blocked 追 blocker/resume_condition，条件未变化时不重派相同操作。
同一意图有新证据时系统至多自动续跑2次，复用原会话。no_new_evidence/continuation_limit 表示需检查现有产物，提出能区分不同解释的新验证，或等待真实条件变化；不要换句话重建同方向去绕过上限。
对高价值线索沿实际数据流/业务状态链继续：本步真实产出满足前置后才派下一步，连到原事实血缘。若只确认版本或表现，下一步应验证消费者、权限边界和实际效果，不将它当漏洞。跨功能路径拆成有依赖的后继意图，当前 worker 不获得新的范围授权。
先补有证据支持、尚有可验证问题的路线，少做无关面扩张。授权不足、缺身份或环境故障应留待恢复，不算阴性结果；全部剩余路线都被这些条件阻塞时可不派新意图，明确记录所需条件并交给主控，不能为凑意图数盲试或宣布安全。`

func compactInvestigationProgress(p *db.InvestigationProgress) map[string]any {
	if p == nil {
		return nil
	}
	clip := func(text string, n int) string {
		runes := []rune(text)
		if len(runes) > n {
			return string(runes[:n]) + "…"
		}
		return text
	}
	unresolved := []string{}
	for i, text := range p.Unresolved {
		if i >= 3 {
			break
		}
		unresolved = append(unresolved, clip(text, 160))
	}
	return map[string]any{"status": p.Status, "validated": p.Validated, "summary": clip(p.Summary, 160), "business_purpose": clip(p.BusinessPurpose, 120), "normal_behavior": clip(p.NormalBehavior, 160), "security_boundary": clip(p.SecurityBoundary, 160), "unresolved": unresolved, "unresolved_total": len(p.Unresolved), "next_action": clip(p.NextAction, 250), "expected_observation": clip(p.ExpectedObservation, 160), "blocker": clip(p.Blocker, 160), "resume_condition": clip(p.ResumeCondition, 160), "hypotheses_total": len(p.Hypotheses), "criteria_checked": len(p.CriteriaResults), "full_detail": "node_detail 读取当前意图 payload.investigation.progress"}
}
