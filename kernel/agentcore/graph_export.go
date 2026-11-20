package agentcore

import (
	"sort"
	"strings"
)

func evidenceChainDetail(nodes []GraphNode, edges []GraphEdge) map[string]any {
	groups := map[string][]map[string]any{
		"features":        {},
		"requests":        {},
		"responses":       {},
		"parameters":      {},
		"vulnerabilities": {},
		"retests":         {},
		"screenshots":     {},
		"files":           {},
		"artifacts":       {},
		"quality":         {},
		"other":           {},
	}
	for _, n := range nodes {
		item := compactEvidenceNode(n)
		switch n.Type {
		case "feature":
			groups["features"] = append(groups["features"], item)
		case "request", "traffic":
			groups["requests"] = append(groups["requests"], item)
		case "response":
			groups["responses"] = append(groups["responses"], item)
		case "parameter":
			groups["parameters"] = append(groups["parameters"], item)
		case "vulnerability":
			groups["vulnerabilities"] = append(groups["vulnerabilities"], item)
		case "retest":
			groups["retests"] = append(groups["retests"], item)
		case "screenshot":
			groups["screenshots"] = append(groups["screenshots"], item)
		case "file", "download":
			groups["files"] = append(groups["files"], item)
		case "artifact", "external_result", "external_agent":
			groups["artifacts"] = append(groups["artifacts"], item)
		case "evidence_quality":
			groups["quality"] = append(groups["quality"], item)
		default:
			if isCoreEvidenceRelated(n.Type) {
				groups["other"] = append(groups["other"], item)
			}
		}
	}
	score, missing := evidenceCoverage(nodes)
	signals := evidenceSignals(&GraphRecord{Nodes: nodes, Edges: edges})
	return map[string]any{
		"groups":         groups,
		"path":           evidencePath(edges),
		"coverage_score": score,
		"missing_core":   missing,
		"chain_quality":  evidenceChainQuality(nodes, edges, signals, missing),
	}
}

func compactEvidenceNode(n GraphNode) map[string]any {
	out := map[string]any{"id": n.ID, "type": n.Type, "label": n.Label}
	for _, key := range []string{"url", "method", "status", "status_code", "reason", "impact", "severity", "confidence", "evidence", "summary", "body_hash", "response_hash", "sha256", "source", "tool", "step_no", "score"} {
		if valuePresent(n.Data[key]) {
			out[key] = n.Data[key]
		}
	}
	params := paramsFromEvidence(n.Data)
	if len(params) > 0 {
		out["parameters"] = params
	}
	if truthy(n.Data["auth_seen"]) || valuePresent(n.Data["auth"]) || valuePresent(n.Data["authorization"]) {
		out["auth_signal"] = true
	}
	if truthy(n.Data["cookie_seen"]) || valuePresent(n.Data["cookies_count"]) {
		out["cookie_signal"] = true
	}
	if valuePresent(n.Data["body_diff"]) || valuePresent(n.Data["diff"]) || valuePresent(n.Data["changed_fields"]) {
		out["diff_signal"] = true
	}
	return out
}

func evidenceTimeline(nodes []GraphNode) []map[string]any {
	var rows []map[string]any
	for _, n := range nodes {
		step := graphIntFromAny(n.Data["step_no"])
		if step == 0 && !strings.HasPrefix(n.ID, "event:") {
			continue
		}
		rows = append(rows, map[string]any{"step_no": step, "id": n.ID, "type": n.Type, "label": n.Label, "tool": fmtAny(n.Data["tool"])})
	}
	sort.Slice(rows, func(i, j int) bool {
		li, lj := graphIntFromAny(rows[i]["step_no"]), graphIntFromAny(rows[j]["step_no"])
		if li == lj {
			return fmtAny(rows[i]["id"]) < fmtAny(rows[j]["id"])
		}
		return li < lj
	})
	return rows
}

func evidencePath(edges []GraphEdge) []map[string]any {
	var out []map[string]any
	for _, e := range edges {
		if strings.HasPrefix(e.Label, "reverse:") {
			continue
		}
		out = append(out, map[string]any{"from": e.From, "to": e.To, "label": e.Label})
		if len(out) >= 80 {
			break
		}
	}
	return out
}

func isCoreEvidenceRelated(typ string) bool {
	switch typ {
	case "browser", "browser_action", "selector", "cookie", "external_agent", "external_result", "artifact", "verification", "code_change":
		return true
	default:
		return strings.HasPrefix(typ, "task.") || strings.HasPrefix(typ, "tool.")
	}
}
