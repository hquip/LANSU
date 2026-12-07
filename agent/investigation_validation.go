package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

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
	byToolUse := make(map[string]string, len(r.evidence))
	for id, ev := range r.evidence {
		if ev.ToolUseID != "" {
			byToolUse[ev.ToolUseID] = id
		}
	}
	resolveID := func(raw string) string {
		trimmed := strings.TrimSpace(raw)
		if _, ok := r.evidence[trimmed]; ok {
			return trimmed
		}
		if mapped, ok := byToolUse[trimmed]; ok {
			return mapped
		}
		return trimmed
	}
	for i := range value.Hypotheses {
		h := &value.Hypotheses[i]
		h.Verdict = strings.ToLower(strings.TrimSpace(h.Verdict))
		for j := range h.EvidenceIDs {
			h.EvidenceIDs[j] = resolveID(h.EvidenceIDs[j])
		}
		for j := range h.ControlEvidenceIDs {
			h.ControlEvidenceIDs[j] = resolveID(h.ControlEvidenceIDs[j])
		}
	}
	for i := range value.CriteriaResults {
		c := &value.CriteriaResults[i]
		c.Outcome = strings.ToLower(strings.TrimSpace(c.Outcome))
		for j := range c.EvidenceIDs {
			c.EvidenceIDs[j] = resolveID(c.EvidenceIDs[j])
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
			add("unresolved", "incomplete", "complete不能包含未决问题；请保存continue及下一步")
		}
	case "continue":
		if len(value.Unresolved) == 0 {
			add("unresolved", "required", "续跑需记录未决问题")
		}
		if strings.TrimSpace(value.NextAction) == "" {
			add("next_action", "required", "续跑需本意图内的下一步")
		}
		if strings.TrimSpace(value.ExpectedObservation) == "" {
			add("expected_observation", "required", "续跑需预期观察")
		}
	case "blocked":
		if strings.TrimSpace(value.Blocker) == "" {
			add("blocker", "required", "受阻需真实阻塞")
		}
		if strings.TrimSpace(value.ResumeCondition) == "" {
			add("resume_condition", "required", "受阻需恢复条件")
		}
	default:
		add("status", "enum", "仅允许complete/continue/blocked")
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
					add(fmt.Sprintf("%s.%s[%d]", prefix, refs.name, j), "unknown_evidence", "证据不属于本意图实际工具结果；只使用get_investigation_progress返回的evidence[].id")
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
				add(fmt.Sprintf("%s.evidence_ids[%d]", prefix, j), "unknown_evidence", "完成条件引用了未知或其他意图的证据")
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
			value, err := r.submit(ctx, raw)
			if err == nil {
				body, _ := json.Marshal(value)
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
			availIDs := make([]string, 0, min(16, len(r.order)))
			startIdx := max(0, len(r.order)-16)
			for _, eid := range r.order[startIdx:] {
				if ev, ok := r.evidence[eid]; ok && ev.Tool != "" {
					availIDs = append(availIDs, eid+" ("+ev.Tool+")")
				} else {
					availIDs = append(availIDs, eid)
				}
			}
			criteriaCount := len(r.criteria)
			r.mu.Unlock()
			body, _ := json.Marshal(map[string]any{"saved": false, "validation_errors": issues, "validation_errors_total": totalIssues, "validation_errors_truncated": totalIssues > len(issues), "available_evidence": availIDs, "intent_criteria_count": criteriaCount, "next": "按所有validation_errors修正原提交，保留真实观察和证据（evidence_ids请直接从available_evidence取ev_前缀ID）。未通过前不写入、不确认完成；不为了修字段重放业务请求。"})
			result := actool.Text(string(body))
			result.IsError = true
			return result, nil
		},
	})
}
