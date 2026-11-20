package agentcore

func evidenceAdvice(missing []string) []string {
	if len(missing) == 0 {
		return []string{"Evidence chain has core nodes for feature, request, response, parameter, vulnerability, and retest."}
	}
	var out []string
	for _, typ := range missing {
		switch typ {
		case "feature":
			out = append(out, "Bind traffic to a business feature such as login, upload, order, profile update, or admin action.")
		case "request":
			out = append(out, "Attach the exact request packet or replay request used for the finding.")
		case "response":
			out = append(out, "Attach response evidence, including status, body difference, header/auth/cookie changes, or returned object.")
		case "parameter":
			out = append(out, "Extract changed parameters and connect them to request/response behavior.")
		case "vulnerability":
			out = append(out, "Add a vulnerability judgment node with reason, impact, and false-positive considerations.")
		case "retest":
			out = append(out, "Run or record a retest and connect before/after evidence.")
		}
	}
	return out
}

func evidenceAdviceWithSignals(missing []string, signals map[string]int) []string {
	return evidenceRecommendations(missing, nil, signals)
}

func evidenceRecommendations(missing []string, missingLinks []string, signals map[string]int) []string {
	out := evidenceAdvice(missing)
	for _, link := range missingLinks {
		switch link {
		case "feature_to_request":
			out = append(out, "Connect the business feature node to the request or captured traffic that exercises it.")
		case "request_to_response":
			out = append(out, "Link each important request to its observed response so status, headers, and body evidence are auditable.")
		case "request_to_parameter":
			out = append(out, "Link request evidence to the parameter nodes that changed during the test.")
		case "response_to_vulnerability":
			out = append(out, "Connect the response difference or response signal to the vulnerability judgment node.")
		case "vulnerability_to_retest":
			out = append(out, "Connect the vulnerability judgment to a retest node that shows before/after or fixed/vulnerable behavior.")
		}
	}
	if signals["diff_evidence"] == 0 {
		out = append(out, "Add before/after or low-privilege/high-privilege response differences to make the judgment easier to audit.")
	}
	if signals["auth_or_cookie_evidence"] == 0 {
		out = append(out, "Attach auth/cookie/header evidence when the finding depends on identity, session, or privilege boundaries.")
	}
	if signals["parameter_evidence"] == 0 {
		out = append(out, "Connect changed request parameters to the observed response or retest result.")
	}
	return out
}

func evidenceSignals(rec *GraphRecord) map[string]int {
	out := map[string]int{
		"status_evidence":         0,
		"auth_or_cookie_evidence": 0,
		"parameter_evidence":      0,
		"diff_evidence":           0,
	}
	if rec == nil {
		return out
	}
	for _, n := range rec.Nodes {
		if n.Type == "parameter" {
			out["parameter_evidence"]++
		}
		if n.Data == nil {
			continue
		}
		if valuePresent(n.Data["status"]) || valuePresent(n.Data["status_code"]) {
			out["status_evidence"]++
		}
		if truthy(n.Data["cookie_seen"]) || truthy(n.Data["auth_seen"]) || valuePresent(n.Data["cookies_count"]) || valuePresent(n.Data["auth"]) || valuePresent(n.Data["authorization"]) {
			out["auth_or_cookie_evidence"]++
		}
		if len(paramsFromEvidence(n.Data)) > 0 {
			out["parameter_evidence"]++
		}
		if valuePresent(n.Data["body_diff"]) || valuePresent(n.Data["diff"]) || valuePresent(n.Data["before"]) || valuePresent(n.Data["after"]) || valuePresent(n.Data["changed_fields"]) {
			out["diff_evidence"]++
		}
	}
	return out
}

func evidenceCoverage(nodes []GraphNode) (float64, []string) {
	counts := map[string]int{}
	signals := evidenceSignals(&GraphRecord{Nodes: nodes})
	for _, n := range nodes {
		counts[n.Type]++
	}
	required := evidenceCoreTypes()
	var missing []string
	score := 0.0
	for _, typ := range required {
		if counts[typ] > 0 {
			score += 1.0 / float64(len(required))
		} else {
			missing = append(missing, typ)
		}
	}
	if counts["screenshot"] > 0 {
		score += 0.08
	}
	if counts["evidence_quality"] > 0 {
		score += 0.08
	}
	if signals["status_evidence"] > 0 {
		score += 0.04
	}
	if signals["auth_or_cookie_evidence"] > 0 {
		score += 0.04
	}
	if signals["parameter_evidence"] > 0 {
		score += 0.04
	}
	if signals["diff_evidence"] > 0 {
		score += 0.06
	}
	if score > 1 {
		score = 1
	}
	return score, missing
}

func evidenceChainQuality(nodes []GraphNode, edges []GraphEdge, signals map[string]int, missing []string) map[string]any {
	if signals == nil {
		signals = evidenceSignals(&GraphRecord{Nodes: nodes, Edges: edges})
	}
	coverageScore, coverageMissing := evidenceCoverage(nodes)
	if missing == nil {
		missing = coverageMissing
	}
	linkScore, missingLinks, linkChecks := evidenceLinkScore(nodes, edges)
	signalScore := evidenceSignalScore(signals)
	retestScore := evidenceRetestScore(nodes, edges)
	finalScore := clampEvidenceScore(coverageScore*0.45 + linkScore*0.35 + signalScore*0.15 + retestScore*0.05)
	grade := evidenceGrade(finalScore, len(missing), len(missingLinks))
	ready := len(missing) == 0 && len(missingLinks) == 0 && finalScore >= 0.82
	return map[string]any{
		"score":            finalScore,
		"grade":            grade,
		"coverage_score":   coverageScore,
		"link_score":       linkScore,
		"signal_score":     signalScore,
		"retest_score":     retestScore,
		"missing_core":     missing,
		"missing_links":    missingLinks,
		"link_checks":      linkChecks,
		"ready_for_report": ready,
		"recommendations":  evidenceRecommendations(missing, missingLinks, signals),
	}
}

func evidenceLinkScore(nodes []GraphNode, edges []GraphEdge) (float64, []string, map[string]bool) {
	nodeTypes := map[string]string{}
	for _, n := range nodes {
		nodeTypes[n.ID] = n.Type
	}
	checks := []struct {
		name  string
		left  []string
		right []string
	}{
		{name: "feature_to_request", left: []string{"feature"}, right: []string{"request", "traffic"}},
		{name: "request_to_response", left: []string{"request", "traffic"}, right: []string{"response"}},
		{name: "request_to_parameter", left: []string{"request", "traffic"}, right: []string{"parameter"}},
		{name: "response_to_vulnerability", left: []string{"response"}, right: []string{"vulnerability"}},
		{name: "vulnerability_to_retest", left: []string{"vulnerability"}, right: []string{"retest"}},
	}
	found := map[string]bool{}
	for _, check := range checks {
		found[check.name] = false
		for _, e := range edges {
			fromType, toType := nodeTypes[e.From], nodeTypes[e.To]
			if evidenceTypeIn(fromType, check.left) && evidenceTypeIn(toType, check.right) {
				found[check.name] = true
				break
			}
			if evidenceTypeIn(fromType, check.right) && evidenceTypeIn(toType, check.left) {
				found[check.name] = true
				break
			}
		}
	}
	var missing []string
	score := 0.0
	for _, check := range checks {
		if found[check.name] {
			score += 1.0 / float64(len(checks))
		} else {
			missing = append(missing, check.name)
		}
	}
	return clampEvidenceScore(score), missing, found
}

func evidenceTypeIn(typ string, candidates []string) bool {
	for _, candidate := range candidates {
		if typ == candidate {
			return true
		}
	}
	return false
}

func evidenceSignalScore(signals map[string]int) float64 {
	if len(signals) == 0 {
		return 0
	}
	required := []string{"status_evidence", "auth_or_cookie_evidence", "parameter_evidence", "diff_evidence"}
	score := 0.0
	for _, key := range required {
		if signals[key] > 0 {
			score += 1.0 / float64(len(required))
		}
	}
	return clampEvidenceScore(score)
}

func evidenceRetestScore(nodes []GraphNode, edges []GraphEdge) float64 {
	retests := map[string]GraphNode{}
	vulnerabilities := map[string]bool{}
	for _, n := range nodes {
		switch n.Type {
		case "retest":
			retests[n.ID] = n
		case "vulnerability":
			vulnerabilities[n.ID] = true
		}
	}
	if len(retests) == 0 {
		return 0
	}
	linked := false
	for _, e := range edges {
		if _, ok := retests[e.From]; ok && vulnerabilities[e.To] {
			linked = true
			break
		}
		if _, ok := retests[e.To]; ok && vulnerabilities[e.From] {
			linked = true
			break
		}
	}
	hasRetestSignal := false
	for _, n := range retests {
		if valuePresent(n.Data["status"]) || valuePresent(n.Data["status_code"]) || valuePresent(n.Data["body_diff"]) || valuePresent(n.Data["diff"]) || len(paramsFromEvidence(n.Data)) > 0 {
			hasRetestSignal = true
			break
		}
	}
	switch {
	case linked && hasRetestSignal:
		return 1
	case linked:
		return 0.75
	case hasRetestSignal:
		return 0.55
	default:
		return 0.35
	}
}

func evidenceGrade(score float64, missingCore, missingLinks int) string {
	switch {
	case score >= 0.82 && missingCore == 0 && missingLinks == 0:
		return "report_ready"
	case score >= 0.68 && missingCore <= 1 && missingLinks <= 1:
		return "strong"
	case score >= 0.42:
		return "partial"
	default:
		return "weak"
	}
}

func clampEvidenceScore(score float64) float64 {
	if score < 0 {
		return 0
	}
	if score > 1 {
		return 1
	}
	return score
}

func evidenceCoreTypes() []string {
	return []string{"feature", "request", "response", "parameter", "vulnerability", "retest"}
}
