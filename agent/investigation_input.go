package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"
)

var (
	progressTopFields        = []string{"status", "summary", "business_purpose", "normal_behavior", "security_boundary", "hypotheses", "unresolved", "next_action", "expected_observation", "blocker", "resume_condition", "criteria_results"}
	progressHypothesisFields = []string{"question", "expected", "observed", "alternative_explanation", "verdict", "evidence_ids", "control_evidence_ids"}
	progressCriterionFields  = []string{"criterion_index", "observed", "outcome", "evidence_ids"}
	// Server-owned checkpoint fields stay caller-rejected; name them explicitly
	// so a model that copied get_investigation_progress output knows to drop them.
	progressServerOwnedFields = map[string]bool{"runid": true, "evidence": true, "fingerprint": true, "validated": true, "reviewrequired": true, "updatedat": true}
	progressTopAliases        = map[string]string{"criteria": "criteria_results", "nextstep": "next_action", "expected": "expected_observation", "resume": "resume_condition"}
	progressHypothesisAliases = map[string]string{"alternative": "alternative_explanation", "evidence": "evidence_ids", "evidenceid": "evidence_ids", "controlevidence": "control_evidence_ids", "controlevidenceid": "control_evidence_ids", "controlids": "control_evidence_ids", "hypothesis": "question"}
	progressCriterionAliases  = map[string]string{"index": "criterion_index", "criterion": "criterion_index", "criteriaindex": "criterion_index", "evidence": "evidence_ids", "evidenceid": "evidence_ids", "result": "outcome"}
	progressStatusRule        = "先按内容判定status：有blocker→blocked；有unresolved、verdict=inconclusive或criteria outcome=unresolved→continue；全部解决且有证据才complete。complete时unresolved/next_action/expected_observation/blocker/resume_condition省略或留空，不写“无”。"
	progressRequiredByStatus  = map[string][]string{
		"complete": {"summary", "business_purpose", "normal_behavior", "security_boundary", "hypotheses[].evidence_ids", "hypotheses[].control_evidence_ids"},
		"continue": {"summary", "unresolved", "next_action", "expected_observation"},
		"blocked":  {"summary", "blocker", "resume_condition"},
	}
)

func progressFieldKey(name string) string {
	return strings.NewReplacer("_", "", "-", "", " ", "").Replace(strings.ToLower(strings.TrimSpace(name)))
}

// normalizeProgressInput repairs formatting variance in a submitted checkpoint
// (camelCase keys, known aliases, a string where a list is expected, a numeric
// string index, echoed server-owned fields) before strict decoding. Unknown
// fields are still rejected with their exact path.
func normalizeProgressInput(raw json.RawMessage) (json.RawMessage, error) {
	var encoded string
	if json.Unmarshal(raw, &encoded) == nil {
		raw = json.RawMessage(encoded)
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var input map[string]any
	if decoder.Decode(&input) != nil || input == nil || len(bytes.TrimSpace(raw[decoder.InputOffset():])) != 0 {
		return nil, &progressValidationError{Issues: []progressValidationIssue{{Path: "$", Code: "invalid_json", Message: "输入须是JSON对象，字段见工具schema"}}}
	}
	issues := []progressValidationIssue{}
	top := normalizeProgressObject(input, "", progressTopFields, progressTopAliases, true, &issues)
	for _, key := range []string{"hypotheses", "criteria_results"} {
		if item, ok := top[key].(map[string]any); ok {
			top[key] = []any{item}
		}
	}
	if list, ok := top["hypotheses"].([]any); ok {
		for i, item := range list {
			if object, ok := item.(map[string]any); ok {
				h := normalizeProgressObject(object, fmt.Sprintf("hypotheses[%d].", i), progressHypothesisFields, progressHypothesisAliases, false, &issues)
				h["evidence_ids"] = progressStringList(h["evidence_ids"], true)
				h["control_evidence_ids"] = progressStringList(h["control_evidence_ids"], true)
				list[i] = h
			}
		}
	}
	if list, ok := top["criteria_results"].([]any); ok {
		for i, item := range list {
			if object, ok := item.(map[string]any); ok {
				c := normalizeProgressObject(object, fmt.Sprintf("criteria_results[%d].", i), progressCriterionFields, progressCriterionAliases, false, &issues)
				c["evidence_ids"] = progressStringList(c["evidence_ids"], true)
				if c["criterion_index"] == nil {
					issues = append(issues, progressValidationIssue{Path: fmt.Sprintf("criteria_results[%d].criterion_index", i), Code: "required", Message: "必须填写对应的completion_criteria索引（从0开始），不能省略或为null"})
				}
				if s, ok := c["criterion_index"].(string); ok {
					if n, err := strconv.Atoi(strings.TrimSpace(s)); err == nil {
						c["criterion_index"] = n
					}
				}
				list[i] = c
			}
		}
	}
	if _, ok := top["unresolved"]; ok {
		top["unresolved"] = progressStringList(top["unresolved"], false)
	}
	if len(issues) > 0 {
		return nil, &progressValidationError{Issues: issues}
	}
	return json.Marshal(top)
}

func normalizeProgressObject(input map[string]any, prefix string, allowed []string, aliases map[string]string, top bool, issues *[]progressValidationIssue) map[string]any {
	canonical := make(map[string]string, len(allowed))
	for _, name := range allowed {
		canonical[progressFieldKey(name)] = name
	}
	keys := make([]string, 0, len(input))
	for key := range input {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	out := make(map[string]any, len(input))
	for _, key := range keys {
		value := input[key]
		folded := progressFieldKey(key)
		name, ok := canonical[folded]
		if !ok {
			name, ok = aliases[folded]
		}
		if !ok {
			if top && progressServerOwnedFields[folded] {
				*issues = append(*issues, progressValidationIssue{Path: prefix + key, Code: "server_owned", Message: "服务端字段，不能由调用方提交；删除该字段后重提"})
				continue
			}
			*issues = append(*issues, progressValidationIssue{Path: prefix + key, Code: "unknown_field", Message: "不支持的字段；仅允许 " + strings.Join(allowed, "/")})
			continue
		}
		// An exact canonical key wins over an alias of the same field.
		if _, exists := out[name]; exists && key != name {
			continue
		}
		out[name] = value
	}
	return out
}

// progressStringList accepts a single string (optionally comma separated for
// ID lists) or null where a list of strings is expected.
func progressStringList(value any, ids bool) any {
	switch v := value.(type) {
	case nil:
		return []any{}
	case string:
		if strings.TrimSpace(v) == "" {
			return []any{}
		}
		if !ids {
			return []any{v}
		}
		out := []any{}
		for _, part := range progressIDToken.FindAllString(v, -1) {
			out = append(out, part)
		}
		return out
	}
	return value
}

// progressIDToken splits an ID list string on commas, semicolons and
// whitespace while keeping an "ev_x (tool)" annotation attached to its ID.
var progressIDToken = regexp.MustCompile(`[^\s\p{Z},，;；()（）]+(?:[\s\p{Z}]*[(（][^()（）]*[)）])?`)

// progressToolAnnotation matches one ID followed by exactly one complete
// parenthesized annotation, as listed by available_evidence.
var progressToolAnnotation = regexp.MustCompile(`^([^\s\p{Z}]+?)[\s\p{Z}]*[(（]([^()（）]*)[)）]$`)

func progressDecodeIssue(err error) *progressValidationError {
	var typeErr *json.UnmarshalTypeError
	if errors.As(err, &typeErr) {
		path := typeErr.Field
		if path == "" {
			path = "$"
		}
		return &progressValidationError{Issues: []progressValidationIssue{{Path: path, Code: "type", Message: fmt.Sprintf("类型错误：应为%s，收到%s", typeErr.Type.String(), typeErr.Value)}}}
	}
	return &progressValidationError{Issues: []progressValidationIssue{{Path: "$", Code: "invalid_input", Message: "进度字段格式错误，请按工具schema修正：" + err.Error()}}}
}

// resolveEvidenceID maps the forms models commonly paste (the "ev_x (tool)"
// listing, a tool_use_id, missing ev_ prefix, wrong case, quotes or a unique
// prefix) to an evidence ID recorded for this run. Unknown IDs are returned
// trimmed so validation still rejects them.
func (r *investigationRun) resolveEvidenceID(raw string, byToolUse map[string]string) string {
	trimmed := strings.TrimFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || r == '"' || r == '\'' || r == '`' })
	if _, ok := r.evidence[trimmed]; ok {
		return trimmed
	}
	if mapped, ok := byToolUse[trimmed]; ok {
		return mapped
	}
	candidate, annotation := trimmed, ""
	if m := progressToolAnnotation.FindStringSubmatch(trimmed); m != nil {
		candidate, annotation = m[1], strings.TrimSpace(m[2])
	}
	if strings.ContainsFunc(candidate, func(r rune) bool { return unicode.IsSpace(r) || r == ',' || r == '(' || r == '（' }) {
		return trimmed
	}
	resolved := r.resolveBareEvidenceID(candidate, byToolUse)
	if resolved == "" {
		return trimmed
	}
	if annotation != "" {
		toolLower := strings.ToLower(strings.TrimSpace(r.evidence[resolved].Tool))
		annLower := strings.ToLower(strings.TrimSpace(annotation))
		if toolLower != "" && annLower != toolLower && !strings.HasPrefix(annLower, toolLower+" ") && !strings.HasPrefix(annLower, toolLower+":") && !strings.HasPrefix(annLower, toolLower+"/") {
			return trimmed
		}
	}
	return resolved
}

func (r *investigationRun) resolveBareEvidenceID(candidate string, byToolUse map[string]string) string {
	if _, ok := r.evidence[candidate]; ok {
		return candidate
	}
	if mapped, ok := byToolUse[candidate]; ok {
		return mapped
	}
	rawLower := strings.ToLower(strings.TrimSpace(candidate))
	// Models frequently paste available_evidence[].digest (full or >=8-char hex prefix)
	// instead of available_evidence[].id; resolve uniquely against this run's real evidence.
	if len(rawLower) >= 8 {
		digestMatch := ""
		for id, ev := range r.evidence {
			d := strings.ToLower(strings.TrimSpace(ev.Digest))
			if d != "" && (d == rawLower || strings.HasPrefix(d, rawLower)) {
				if digestMatch != "" && digestMatch != id {
					digestMatch = ""
					break
				}
				digestMatch = id
			}
		}
		if digestMatch != "" {
			return digestMatch
		}
	}
	candidate = rawLower
	if strings.HasPrefix(candidate, "ev-") {
		candidate = "ev_" + candidate[3:]
	} else if !strings.HasPrefix(candidate, "ev_") {
		candidate = "ev_" + candidate
	}
	if _, ok := r.evidence[candidate]; ok {
		return candidate
	}
	if len(candidate) >= len("ev_")+8 {
		match := ""
		for id := range r.evidence {
			if strings.HasPrefix(id, candidate) {
				if match != "" {
					return ""
				}
				match = id
			}
		}
		if match != "" {
			return match
		}
	}
	return ""
}

func dedupeProgressIDs(ids []string) []string {
	seen := make(map[string]bool, len(ids))
	out := ids[:0]
	for _, id := range ids {
		if !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}
