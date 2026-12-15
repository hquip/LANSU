package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"unicode"

	"lansu/db"
	"xbai/permission"
	actool "xbai/tool"
)

type progressValidationIssue struct {
	Path    string `json:"path"`
	Code    string `json:"code"`
	Message string `json:"message"`
}
type progressValidationError struct{ Issues []progressValidationIssue }

type progressPersistenceError struct{ err error }

func (e *progressPersistenceError) Error() string {
	return "进度校验通过，但保存失败；未确认落库"
}
func (e *progressPersistenceError) Unwrap() error { return e.err }

func (e *progressValidationError) Error() string {
	parts := []string{}
	for _, issue := range e.Issues {
		parts = append(parts, issue.Path+": "+issue.Message)
	}
	return strings.Join(parts, "; ")
}

// normalizeSubmittedProgress coerces harmless formatting variance (such as passing
// a tool_use_id instead of its paired ev_* digest ID, casing whitespace on enums,
// or omitting redundant continue fields when inconclusive hypotheses already state them)
// while preserving strict verification requirements for status="complete".
func (r *investigationRun) normalizeSubmittedProgress(value *db.InvestigationProgress) {
	if value == nil {
		return
	}
	value.Status = strings.ToLower(strings.TrimSpace(value.Status))
	switch value.Status {
	case "completed", "done", "finished":
		value.Status = "complete"
	case "in_progress", "pending", "partial":
		value.Status = "continue"
	case "waiting", "stuck":
		value.Status = "blocked"
	}
	byToolUse := make(map[string]string, len(r.evidence))
	for id, ev := range r.evidence {
		if ev.ToolUseID != "" {
			byToolUse[ev.ToolUseID] = id
		}
	}
	resolveIDs := func(ids []string) []string {
		for j := range ids {
			ids[j] = r.resolveEvidenceID(ids[j], byToolUse)
		}
		return ids
	}
	for i := range value.Hypotheses {
		h := &value.Hypotheses[i]
		h.Verdict = strings.ToLower(strings.TrimSpace(h.Verdict))
		switch h.Verdict {
		case "unknown", "uncertain", "pending":
			h.Verdict = "inconclusive"
		}
		h.EvidenceIDs = resolveIDs(h.EvidenceIDs)
		h.ControlEvidenceIDs = resolveIDs(h.ControlEvidenceIDs)
	}
	for i := range value.CriteriaResults {
		c := &value.CriteriaResults[i]
		c.Outcome = strings.ToLower(strings.TrimSpace(c.Outcome))
		switch c.Outcome {
		case "passed", "satisfied", "complete", "completed", "done":
			c.Outcome = "met"
		case "unmet", "pending", "incomplete", "failed", "not_met":
			c.Outcome = "unresolved"
		}
		c.EvidenceIDs = resolveIDs(c.EvidenceIDs)
	}
	if value.Status == "complete" {
		kept := value.Unresolved[:0]
		for _, text := range value.Unresolved {
			if !progressNoneMarker(text) {
				kept = append(kept, text)
			}
		}
		value.Unresolved = kept
		if progressNoneMarker(value.Blocker) {
			value.Blocker = ""
		}
	}
	if value.Status == "continue" && len(value.Unresolved) == 0 {
		for _, h := range value.Hypotheses {
			if h.Verdict == "inconclusive" && strings.TrimSpace(h.Question) != "" {
				value.Unresolved = append(value.Unresolved, strings.TrimSpace(h.Question))
			}
		}
	}
}

// progressNoneMarkers are unresolved entries that only state nothing remains.
var progressNoneMarkers = map[string]bool{"无": true, "暂无": true, "没有": true, "无未决": true, "无未决问题": true, "无未决事项": true, "没有未决问题": true, "已全部解决": true, "全部已解决": true, "none": true, "n/a": true, "na": true, "null": true, "nil": true, "nothing": true, "-": true, "—": true, "/": true}

func progressNoneMarker(text string) bool {
	trimmed := strings.ToLower(strings.TrimFunc(text, func(r rune) bool {
		return unicode.IsSpace(r) || strings.ContainsRune("。.;；,，!！", r)
	}))
	return trimmed == "" || progressNoneMarkers[trimmed]
}

// progressStatusAdjustment records a status=complete submission that was saved
// under the status its own unresolved content requires.
type progressStatusAdjustment struct {
	Requested string   `json:"requested"`
	Saved     string   `json:"saved"`
	Pending   []string `json:"pending"`
	Note      string   `json:"note"`
}

// progressPendingPaths lists the fields of a submission that still carry
// unresolved work and therefore contradict status=complete.
func progressPendingPaths(value db.InvestigationProgress) []string {
	pending := []string{}
	if len(value.Unresolved) > 0 {
		pending = append(pending, "unresolved")
	}
	for i, h := range value.Hypotheses {
		if h.Verdict == "inconclusive" {
			pending = append(pending, fmt.Sprintf("hypotheses[%d].verdict", i))
		}
	}
	for i, c := range value.CriteriaResults {
		if c.Outcome == "unresolved" {
			pending = append(pending, fmt.Sprintf("criteria_results[%d].outcome", i))
		}
	}
	if strings.TrimSpace(value.Blocker) != "" {
		pending = append(pending, "blocker")
	}
	return pending
}

// reconcileCompleteStatus never relaxes complete: a complete submission that
// itself states unresolved work is saved as continue (or blocked) only when it
// fully satisfies that status's own validation; otherwise complete validation
// reports every conflict.
func (r *investigationRun) reconcileCompleteStatus(value *db.InvestigationProgress) *progressStatusAdjustment {
	if value.Status != "complete" {
		return nil
	}
	pending := progressPendingPaths(*value)
	if len(pending) == 0 {
		return nil
	}
	// A real blocker takes priority: such a submission may only become blocked.
	candidate := *value
	candidate.Status = "continue"
	if strings.TrimSpace(value.Blocker) != "" {
		candidate.Status = "blocked"
	} else if len(candidate.Unresolved) == 0 {
		candidate.Unresolved = r.derivedUnresolved(candidate)
	}
	if r.validateProgress(candidate) != nil {
		return nil
	}
	*value = candidate
	return &progressStatusAdjustment{Requested: "complete", Saved: candidate.Status, Pending: pending, Note: "提交中仍有未决项，complete未被接受；已按" + candidate.Status + "保存真实进度。全部解决并有证据后再保存complete。"}
}

func (r *investigationRun) derivedUnresolved(value db.InvestigationProgress) []string {
	out := []string{}
	for _, h := range value.Hypotheses {
		if h.Verdict == "inconclusive" && strings.TrimSpace(h.Question) != "" {
			out = append(out, strings.TrimSpace(h.Question))
		}
	}
	for _, c := range value.CriteriaResults {
		if c.Outcome != "unresolved" {
			continue
		}
		if c.Index >= 0 && c.Index < len(r.criteria) {
			out = append(out, "完成条件未满足："+r.criteria[c.Index])
		} else if text := strings.TrimSpace(c.Observed); text != "" {
			out = append(out, "完成条件未满足："+text)
		}
	}
	return out
}

func completeConflictMessage(value db.InvestigationProgress) string {
	missing := []string{}
	if strings.TrimSpace(value.NextAction) == "" {
		missing = append(missing, "next_action")
	}
	if strings.TrimSpace(value.ExpectedObservation) == "" {
		missing = append(missing, "expected_observation")
	}
	msg := "complete不能包含未决问题；请保存continue及下一步"
	if len(missing) > 0 {
		msg += "（补" + strings.Join(missing, "/") + "后系统会直接按continue保存）"
	}
	return msg + "；若确已解决，删除该项并保留证据"
}

// All semantic checks run together. A failed checkpoint never mutates review
// state, assigns evidence, or writes a draft that could be mistaken for success.
func (r *investigationRun) validateProgress(value db.InvestigationProgress) error {
	issues := []progressValidationIssue{}
	add := func(path, code, message string) {
		issues = append(issues, progressValidationIssue{path, code, message})
	}
	if strings.TrimSpace(value.Summary) == "" {
		add("summary", "required", "需要非空总结")
	}
	if len(value.Hypotheses) > 8 {
		add("hypotheses", "limit", "最多8项")
	}
	if len(value.Unresolved) > 12 {
		add("unresolved", "limit", "最多12项")
	}
	switch value.Status {
	case "complete":
		for _, field := range []struct{ name, value string }{{"business_purpose", value.BusinessPurpose}, {"normal_behavior", value.NormalBehavior}, {"security_boundary", value.SecurityBoundary}} {
			if strings.TrimSpace(field.value) == "" {
				add(field.name, "required", "完成前需填写真实说明，不能使用空值")
			}
		}
		if len(value.Hypotheses) == 0 {
			add("hypotheses", "required", "完成前需核对至少一个本意图实际问题")
		}
		if len(value.Unresolved) > 0 {
			add("unresolved", "incomplete", completeConflictMessage(value))
		}
		if strings.TrimSpace(value.Blocker) != "" {
			add("blocker", "incomplete", "complete不能包含阻塞；仍阻塞请保存blocked并填写resume_condition，已解除则删除blocker")
		}
	case "continue":
		if len(value.Unresolved) == 0 {
			add("unresolved", "required", "status=continue时必填：未决问题列表")
		}
		if strings.TrimSpace(value.NextAction) == "" {
			add("next_action", "required", "status=continue时必填：本意图内的下一步")
		}
		if strings.TrimSpace(value.ExpectedObservation) == "" {
			add("expected_observation", "required", "status=continue时必填：预期观察")
		}
	case "blocked":
		if strings.TrimSpace(value.Blocker) == "" {
			add("blocker", "required", "status=blocked时必填：真实阻塞")
		}
		if strings.TrimSpace(value.ResumeCondition) == "" {
			add("resume_condition", "required", "status=blocked时必填：恢复条件")
		}
	default:
		add("status", "enum", fmt.Sprintf("仅允许complete/continue/blocked，收到%q；无法完成时用continue或blocked", value.Status))
	}
	used := map[string]bool{}
	for i, h := range value.Hypotheses {
		prefix := fmt.Sprintf("hypotheses[%d]", i)
		for _, field := range []struct{ name, value string }{{"question", h.Question}, {"expected", h.Expected}, {"observed", h.Observed}, {"alternative_explanation", h.Alternative}} {
			if strings.TrimSpace(field.value) == "" {
				add(prefix+"."+field.name, "required", "假设需包含正常预期、实际观察和替代解释")
			}
		}
		if h.Verdict != "supported" && h.Verdict != "refuted" && h.Verdict != "inconclusive" {
			add(prefix+".verdict", "enum", "仅允许supported/refuted/inconclusive")
		}
		if value.Status == "complete" {
			if h.Verdict == "inconclusive" {
				add(prefix+".verdict", "inconclusive", "仍存疑，不能宣布本意图完成；按真实未决事项保存continue或blocked")
			}
			if len(h.EvidenceIDs) == 0 {
				add(prefix+".evidence_ids", "required", "需要本意图真实观察证据ID")
			}
			if len(h.ControlEvidenceIDs) == 0 {
				add(prefix+".control_evidence_ids", "required", "缺正常对照，不能宣布本意图完成；同一实际结果可以包含正常和问题分支，但须说明观察")
			}
		}
		for _, refs := range []struct {
			name string
			ids  []string
		}{{"evidence_ids", h.EvidenceIDs}, {"control_evidence_ids", h.ControlEvidenceIDs}} {
			for j, id := range refs.ids {
				if _, ok := r.evidence[id]; !ok {
					add(fmt.Sprintf("%s.%s[%d]", prefix, refs.name, j), "unknown_evidence", fmt.Sprintf("证据%q不属于本意图实际工具结果；只使用available_evidence中的id", id))
				} else {
					used[id] = true
				}
			}
		}
	}
	if value.Status == "complete" && len(used) == 0 {
		add("hypotheses", "no_evidence", "没有可核对的实际验证结果")
	}
	if len(value.CriteriaResults) > 8 {
		add("criteria_results", "limit", "完成条件检查超过8项")
	}
	seen := map[int]bool{}
	if len(r.criteria) == 0 && len(value.CriteriaResults) > 0 {
		add("criteria_results", "no_intent_criteria", "当前意图completion_criteria为0项，criteria_results必须为[]；不要用任务级验收代替")
	}
	for i, c := range value.CriteriaResults {
		prefix := fmt.Sprintf("criteria_results[%d]", i)
		if c.Index < 0 || c.Index >= len(r.criteria) {
			if len(r.criteria) > 0 {
				add(prefix+".criterion_index", "range", fmt.Sprintf("仅允许当前意图索引0..%d", len(r.criteria)-1))
			}
		} else if seen[c.Index] {
			add(prefix+".criterion_index", "duplicate", "完成条件索引重复")
		} else {
			seen[c.Index] = true
		}
		if strings.TrimSpace(c.Observed) == "" {
			add(prefix+".observed", "required", "需要当前条件的实际观察")
		}
		if c.Outcome != "met" && c.Outcome != "unresolved" {
			add(prefix+".outcome", "enum", "仅允许met/unresolved")
		}
		if value.Status == "complete" && (c.Outcome != "met" || len(c.EvidenceIDs) == 0) {
			add(prefix, "incomplete", "当前意图完成条件尚未验证，需要met和真实证据ID")
		}
		for j, id := range c.EvidenceIDs {
			if _, ok := r.evidence[id]; !ok {
				add(fmt.Sprintf("%s.evidence_ids[%d]", prefix, j), "unknown_evidence", fmt.Sprintf("完成条件引用了未知或其他意图的证据%q；只使用available_evidence中的id", id))
			}
		}
	}
	if value.Status == "complete" && len(seen) != len(r.criteria) {
		add("criteria_results", "missing_criteria", "需要逐项回应本意图completion_criteria，不能用无关浅测替代")
	}
	if len(issues) > 0 {
		return &progressValidationError{Issues: issues}
	}
	return nil
}

func (r *investigationRun) progressSubmissionTool(schema map[string]any) actool.Tool {
	return actool.Define(actool.Definition{Name: "save_investigation_progress", Description: "保存本意图进度。输入由领域校验器完整核对；失败一次返回全部validation_errors及精确字段路径，saved=false时未写入。只改正指出字段，不从头重做业务动作。不改变漏洞确认状态。", Schema: schema, RawInput: true,
		Inspect: func(context.Context, json.RawMessage, permission.PolicyContext) permission.CheckResult {
			return permission.Permit()
		},
		Execute: func(ctx context.Context, raw json.RawMessage, _ *actool.ExecutionContext) (actool.Result, error) {
			value, adjustment, err := r.submitChecked(ctx, raw)
			if err == nil {
				body, _ := json.Marshal(value)
				if adjustment != nil {
					var out map[string]any
					_ = json.Unmarshal(body, &out)
					out["status_adjusted"] = adjustment
					body, _ = json.Marshal(out)
				}
				return actool.Text(string(body)), nil
			}
			var persistence *progressPersistenceError
			if errors.As(err, &persistence) {
				body, _ := json.Marshal(map[string]any{"saved": false, "error_code": "persistence_failed", "next": "当前进度尚未确认保存。先核对平台存储与任务状态，再重试保存原有进度；不要更改真实结论或重放业务操作。"})
				result := actool.Text(string(body))
				result.IsError = true
				return result, nil
			}
			issues := []progressValidationIssue{{Path: "$", Code: "invalid_input", Message: err.Error()}}
			var validation *progressValidationError
			if errors.As(err, &validation) {
				issues = validation.Issues
			}
			// A bounded diagnostic is enough to repair the input; never echo raw
			// model arguments or server-owned checkpoint fields back as a draft.
			totalIssues := len(issues)
			if len(issues) > 32 {
				issues = issues[:32]
			}
			for i := range issues {
				if len([]rune(issues[i].Message)) > 400 {
					issues[i].Message = string([]rune(issues[i].Message)[:400])
				}
			}
			r.mu.Lock()
			availIDs := make([]map[string]string, 0, min(16, len(r.order)))
			startIdx := max(0, len(r.order)-16)
			for _, eid := range r.order[startIdx:] {
				ev := r.evidence[eid]
				entry := map[string]string{"id": eid, "tool": ev.Tool}
				if d := trimPreview(ev.Digest, 60); d != "" {
					entry["digest"] = d
				}
				availIDs = append(availIDs, entry)
			}
			criteriaCount := len(r.criteria)
			criteriaList := append([]string(nil), r.criteria...)
			r.mu.Unlock()
			payload := map[string]any{
				"saved":                       false,
				"validation_errors":           issues,
				"validation_errors_total":     totalIssues,
				"validation_errors_truncated": totalIssues > len(issues),
				"available_evidence":          availIDs,
				"intent_criteria_count":       criteriaCount,
				"required_fields_by_status":   progressRequiredByStatus,
				"status_rule":                 progressStatusRule,
				"next":                        "按所有validation_errors修正原提交，保留真实观察和证据（evidence_ids只填available_evidence[].id的原值，不附工具名）。未通过前不写入、不确认完成；不为了修字段重放业务请求。",
			}
			if len(criteriaList) > 0 {
				payload["intent_criteria"] = criteriaList
			}
			body, _ := json.Marshal(payload)
			result := actool.Text(string(body))
			result.IsError = true
			return result, nil
		},
	})
}
