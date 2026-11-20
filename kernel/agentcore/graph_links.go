package agentcore

import (
	"encoding/json"
	"net/url"
	"strings"
)

func addResponseNode(rec *GraphRecord, parentID, eventID string, data map[string]any, short string) {
	if rec == nil || strings.TrimSpace(parentID) == "" {
		return
	}
	status := firstNonEmpty(fmtAny(data["status"]), fmtAny(data["status_code"]))
	if status == "" && !truthy(data["cookie_seen"]) && !truthy(data["auth_seen"]) && len(paramsFromEvidence(data)) == 0 && strings.TrimSpace(short) == "" {
		return
	}
	respData := map[string]any{
		"status":      status,
		"url":         data["url"],
		"params":      data["params"],
		"cookie_seen": data["cookie_seen"],
		"auth_seen":   data["auth_seen"],
		"summary":     short,
		"step_no":     data["step_no"],
		"method":      data["method"],
	}
	label := firstNonEmpty("HTTP "+status, short, "response")
	if strings.TrimSpace(status) == "" {
		label = firstLabel(short, "response")
	}
	respID := "response:" + eventID
	rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: respID, Type: "response", Label: label, Data: respData})
	rec.Edges = append(rec.Edges, GraphEdge{From: parentID, To: respID, Label: "response"})
}

func addQualityNode(rec *GraphRecord, eventNode, id string, data map[string]any) {
	score := 0.2
	if data["status"] != nil {
		score += 0.2
	}
	if data["cookie_seen"] == true || data["auth_seen"] == true {
		score += 0.2
	}
	if len(paramsFromEvidence(data)) > 0 {
		score += 0.2
	}
	qID := "quality:" + id
	rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: qID, Type: "evidence_quality", Label: "quality", Data: map[string]any{"score": score}})
	rec.Edges = append(rec.Edges, GraphEdge{From: eventNode, To: qID, Label: "quality"})
}

func bindRequestToFeature(rec *GraphRecord, requestID, rawURL, eventID, relation string) string {
	if rec == nil || strings.TrimSpace(requestID) == "" || strings.TrimSpace(rawURL) == "" {
		return ""
	}
	featureID := bestFeatureForURL(rec, rawURL)
	if featureID == "" {
		featureID = inferredFeatureForURL(rec, rawURL, eventID)
	}
	if featureID == "" {
		return ""
	}
	label := "generates_request"
	switch strings.TrimSpace(relation) {
	case "resource":
		label = "generates_resource"
	case "retest":
		label = "retest_request"
	case "request":
		label = "uses_request"
	}
	rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: featureID, To: requestID, Label: label})
	return featureID
}

func bestFeatureForURL(rec *GraphRecord, rawURL string) string {
	target, err := url.Parse(strings.TrimSpace(rawURL))
	if rec == nil || err != nil || target.Host == "" {
		return ""
	}
	bestID := ""
	bestScore := 0
	for _, n := range rec.Nodes {
		if n.Type != "feature" {
			continue
		}
		candidateURL := ""
		if n.Data != nil {
			candidateURL = fmtAny(n.Data["url"])
		}
		if candidateURL == "" {
			candidateURL = n.Label
		}
		candidate, err := url.Parse(strings.TrimSpace(candidateURL))
		if err != nil || candidate.Host == "" || !strings.EqualFold(candidate.Host, target.Host) {
			continue
		}
		score := 10
		cp := strings.Trim(candidate.EscapedPath(), "/")
		tp := strings.Trim(target.EscapedPath(), "/")
		switch {
		case cp == "":
			score += 1
		case tp == cp:
			score += 100 + len(cp)
		case strings.HasPrefix(tp, cp+"/"):
			score += 60 + len(cp)
		case strings.HasPrefix(cp, tp+"/"):
			score += 30 + len(tp)
		}
		if score > bestScore {
			bestScore = score
			bestID = n.ID
		}
	}
	return bestID
}

func inferredFeatureForURL(rec *GraphRecord, rawURL, eventID string) string {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if rec == nil || err != nil || u.Host == "" {
		return ""
	}
	label := u.Host
	if strings.TrimSpace(u.Path) != "" && u.Path != "/" {
		label += u.EscapedPath()
	}
	id := "feature:" + eventID + ":http:" + safeGraphPart(label)
	rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: id, Type: "feature", Label: label, Data: map[string]any{"url": rawURL, "source": "http_inferred"}})
	return id
}

func screenshotsFromJSON(text string) []string {
	var out []string
	var v any
	if json.Unmarshal([]byte(text), &v) != nil {
		return nil
	}
	var walk func(any)
	walk = func(x any) {
		switch t := x.(type) {
		case map[string]any:
			for k, v := range t {
				if strings.EqualFold(k, "screenshot") {
					if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
						out = append(out, strings.TrimSpace(s))
					}
				}
				walk(v)
			}
		case []any:
			for _, it := range t {
				walk(it)
			}
		}
	}
	walk(v)
	return out
}

func firstLabel(s, fallback string) string {
	if strings.TrimSpace(s) != "" {
		return s
	}
	return fallback
}
