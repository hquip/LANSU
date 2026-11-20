package agentcore

import (
	"fmt"
	"strings"
)

func (rec *GraphRecord) addAutoEvidence(eventNode string, ev Event) {
	if rec == nil || ev.Type != EventToolResult {
		return
	}
	text := strings.TrimSpace(ev.Text)
	short := clampString(strings.Join(strings.Fields(text), " "), 120)
	add := func(id, typ, label string, data map[string]any) {
		rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: id, Type: typ, Label: label, Data: data})
		rec.Edges = append(rec.Edges, GraphEdge{From: eventNode, To: id, Label: "evidence"})
	}
	switch ev.Tool {
	case "http_get", "http_request":
		data := httpEvidenceData(text)
		data["tool"] = ev.Tool
		requestID := "request:" + ev.ID
		data["step_no"] = ev.StepNo
		add(requestID, "request", firstLabel(short, ev.Tool), data)
		bindRequestToFeature(rec, requestID, fmtAny(data["url"]), ev.ID, "request")
		for _, p := range paramsFromEvidence(data) {
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: "param:" + ev.ID + ":" + p, Type: "parameter", Label: p})
			rec.Edges = append(rec.Edges, GraphEdge{From: requestID, To: "param:" + ev.ID + ":" + p, Label: "has_param"})
		}
		addResponseNode(rec, requestID, ev.ID, data, short)
		addQualityNode(rec, eventNode, ev.ID, data)
	case "http_analyze":
		data := httpAnalysisEvidenceData(text)
		data["tool"] = ev.Tool
		data["step_no"] = ev.StepNo
		requestID := "request:" + ev.ID
		label := strings.TrimSpace(fmtAny(data["method"]) + " " + fmtAny(data["path"]))
		add(requestID, "request", firstLabel(label, "analyzed HTTP request"), data)
		bindRequestToFeature(rec, requestID, fmtAny(data["url"]), ev.ID, "request")
		for _, parameter := range paramsFromEvidence(data) {
			paramID := "param:" + ev.ID + ":" + safeGraphPart(parameter)
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: paramID, Type: "parameter", Label: parameter, Data: map[string]any{"source": "http_analyze"}})
			rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: requestID, To: paramID, Label: "has_param"})
		}
		addQualityNode(rec, eventNode, ev.ID, data)
	case "read_capx_traffic":
		add("traffic:"+ev.ID, "traffic", firstLabel(short, "capx traffic"), map[string]any{"tool": ev.Tool})
	case "capx_replay_request":
		data := httpEvidenceData(text)
		data["tool"] = ev.Tool
		data["step_no"] = ev.StepNo
		retestID := "retest:" + ev.ID
		add(retestID, "retest", firstLabel(short, "capx replay"), data)
		bindRequestToFeature(rec, retestID, fmtAny(data["url"]), ev.ID, "retest")
		addResponseNode(rec, retestID, ev.ID, data, short)
		addQualityNode(rec, eventNode, ev.ID, data)
	case "agent_browser_start", "agent_browser_action", "agent_browser_flow":
		data := browserEvidenceData(text)
		data["tool"] = ev.Tool
		add("browser:"+ev.ID, "browser", firstLabel(short, ev.Tool), data)
		if action, _ := data["action"].(string); action != "" {
			actionID := "browser_action:" + ev.ID
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: actionID, Type: "browser_action", Label: action, Data: data})
			rec.Edges = append(rec.Edges, GraphEdge{From: "browser:" + ev.ID, To: actionID, Label: "action"})
		}
		if pageURL, _ := data["url"].(string); pageURL != "" {
			featureID := "feature:" + ev.ID
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: featureID, Type: "feature", Label: firstLabel(pageURL, "browser feature"), Data: map[string]any{"url": pageURL, "title": data["title"], "source": "browser"}})
			rec.Edges = append(rec.Edges, GraphEdge{From: "browser:" + ev.ID, To: featureID, Label: "observes"})
			for _, p := range paramsFromEvidence(data) {
				paramID := "param:" + ev.ID + ":" + p
				rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: paramID, Type: "parameter", Label: p})
				rec.Edges = append(rec.Edges, GraphEdge{From: featureID, To: paramID, Label: "has_param"})
			}
		}
		for i, action := range browserActionableFeatures(data) {
			if i >= 80 {
				break
			}
			label := firstNonEmpty(action["feature"], action["label"], action["text"], action["selector"], "actionable feature")
			featureID := "feature:" + ev.ID + ":action:" + safeGraphPart(label+":"+action["selector"])
			featureData := mapStringToAny(action)
			featureData["source"] = "actionable_dom"
			if valuePresent(data["url"]) {
				featureData["url"] = data["url"]
			}
			if valuePresent(data["title"]) {
				featureData["title"] = data["title"]
			}
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: featureID, Type: "feature", Label: label, Data: featureData})
			rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: "browser:" + ev.ID, To: featureID, Label: "discovers_feature"})
			if selector := strings.TrimSpace(action["selector"]); selector != "" {
				selID := "selector:" + ev.ID + ":action:" + safeGraphPart(selector)
				rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: selID, Type: "selector", Label: selector, Data: map[string]any{"quality": action["selector_quality"], "source": "actionable_dom"}})
				rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: featureID, To: selID, Label: "uses_selector"})
			}
			if param := strings.TrimSpace(action["parameter"]); param != "" && param != "text" {
				paramID := "param:" + ev.ID + ":action:" + safeGraphPart(param)
				rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: paramID, Type: "parameter", Label: param, Data: map[string]any{"source": "actionable_dom", "feature": action["feature"]}})
				rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: featureID, To: paramID, Label: "has_param"})
			}
		}
		if selector, _ := data["selector"].(string); selector != "" {
			selID := "selector:" + ev.ID
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: selID, Type: "selector", Label: selector})
			rec.Edges = append(rec.Edges, GraphEdge{From: "browser:" + ev.ID, To: selID, Label: "uses_selector"})
		}
		if selectors, ok := data["filled_selectors"].([]string); ok {
			for i, selector := range selectors {
				if i >= 20 {
					break
				}
				if strings.TrimSpace(selector) == "" {
					continue
				}
				selID := "selector:" + ev.ID + ":filled:" + safeGraphPart(selector)
				rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: selID, Type: "selector", Label: selector, Data: map[string]any{"source": "fill_form"}})
				rec.Edges = append(rec.Edges, GraphEdge{From: "browser:" + ev.ID, To: selID, Label: "fills_selector"})
			}
		}
		for i, req := range browserResourceRequests(data) {
			if i >= 12 {
				break
			}
			label := firstLabel(strings.TrimSpace(req["url"]), "browser request")
			reqID := "request:" + ev.ID + ":browser:" + safeGraphPart(label)
			reqData := mapStringToAny(req)
			if params := queryParamsFromURL(req["url"]); len(params) > 0 {
				reqData["params"] = params
			}
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: reqID, Type: "request", Label: label, Data: reqData})
			rec.Edges = append(rec.Edges, GraphEdge{From: "browser:" + ev.ID, To: reqID, Label: "resource"})
			bindRequestToFeature(rec, reqID, req["url"], ev.ID, "resource")
			for _, p := range paramsFromEvidence(reqData) {
				paramID := "param:" + ev.ID + ":browser:" + safeGraphPart(p)
				rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: paramID, Type: "parameter", Label: p})
				rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: reqID, To: paramID, Label: "has_param"})
			}
		}
		for i, dl := range browserDownloads(data) {
			if i >= 20 {
				break
			}
			path := strings.TrimSpace(dl["path"])
			if path == "" {
				path = strings.TrimSpace(dl["name"])
			}
			if path == "" {
				continue
			}
			fileID := "file:" + path
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: fileID, Type: "download", Label: path, Data: mapStringToAny(dl)})
			rec.Edges = append(rec.Edges, GraphEdge{From: "browser:" + ev.ID, To: fileID, Label: "download"})
		}
		if n, ok := data["cookies_count"].(int); ok && n > 0 {
			cookieID := "cookie:" + ev.ID
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: cookieID, Type: "cookie", Label: "cookies", Data: map[string]any{"count": n, "url": data["url"]}})
			rec.Edges = append(rec.Edges, GraphEdge{From: "browser:" + ev.ID, To: cookieID, Label: "cookie"})
		}
		if keys, ok := data["storage_keys"].([]string); ok && len(keys) > 0 {
			for i, key := range keys {
				if i >= 20 {
					break
				}
				paramID := "param:" + ev.ID + ":storage:" + safeGraphPart(key)
				rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: paramID, Type: "parameter", Label: key, Data: map[string]any{"source": "browser_storage"}})
				rec.Edges = append(rec.Edges, GraphEdge{From: "browser:" + ev.ID, To: paramID, Label: "storage_key"})
			}
		}
		for _, shot := range screenshotsFromJSON(text) {
			fileID := "file:" + shot
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: fileID, Type: "screenshot", Label: shot})
			rec.Edges = append(rec.Edges, GraphEdge{From: "browser:" + ev.ID, To: fileID, Label: "screenshot"})
		}
	case "run_retest":
		add("vulnerability:"+ev.ID, "vulnerability", firstLabel(short, "retest results"), map[string]any{"tool": ev.Tool})
	case "workspace_apply_patch", "workspace_write_file":
		add("code_change:"+ev.ID, "code_change", firstLabel(short, ev.Tool), map[string]any{"tool": ev.Tool})
	case "workspace_run_command":
		add("verification:"+ev.ID, "verification", firstLabel(short, "command result"), map[string]any{"tool": ev.Tool})
	case "external_agent_call", "external_agent_protocol", "external_agent_ingest", "external_agent_session_append", "external_agent_session_artifacts", "external_agent_session_result":
		data := externalEvidenceData(text)
		data["tool"] = ev.Tool
		add("external_agent:"+ev.ID, "external_agent", firstLabel(short, ev.Tool), data)
		rec.addExternalStreamEvidence(ev.ID, text)
		for i, art := range externalArtifactsFromToolJSON(text) {
			if i >= 50 {
				break
			}
			label := firstNonEmpty(art.Name, art.Path, art.URL, art.ID, "artifact")
			artID := "artifact:" + ev.ID + ":" + safeGraphPart(label)
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: artID, Type: "artifact", Label: label, Data: externalArtifactData(art)})
			rec.Edges = append(rec.Edges, GraphEdge{From: "external_agent:" + ev.ID, To: artID, Label: "artifact"})
			if strings.TrimSpace(art.Path) != "" {
				fileID := "file:" + art.Path
				rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: fileID, Type: "file", Label: art.Path, Data: externalArtifactData(art)})
				rec.Edges = append(rec.Edges, GraphEdge{From: artID, To: fileID, Label: "file"})
			}
		}
		if res := externalResultFromToolJSON(text); res != nil {
			resultID := "external_result:" + ev.ID
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: resultID, Type: "external_result", Label: firstNonEmpty(res.Summary, res.Status, "external result"), Data: externalResultData(*res)})
			rec.Edges = append(rec.Edges, GraphEdge{From: "external_agent:" + ev.ID, To: resultID, Label: "result"})
			for i, finding := range res.Findings {
				if i >= 50 {
					break
				}
				label := firstNonEmpty(finding.Title, finding.ID, "finding")
				fID := "vulnerability:" + ev.ID + ":external:" + safeGraphPart(label)
				findingData := externalFindingData(finding)
				rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: fID, Type: "vulnerability", Label: label, Data: findingData})
				rec.Edges = append(rec.Edges, GraphEdge{From: resultID, To: fID, Label: "finding"})
				rec.addExternalFindingEvidence(ev.ID, fID, finding)
			}
		}
	}
}

func (rec *GraphRecord) addExternalStreamEvidence(eventID, text string) {
	if rec == nil {
		return
	}
	for i, item := range externalStreamSamplesFromToolJSON(text) {
		if i >= 50 {
			break
		}
		evType := firstNonEmpty(fmtAny(item["type"]), "external_event")
		evText := firstNonEmpty(fmtAny(item["text"]), fmtAny(item["message"]), evType)
		data := externalStreamSampleData(item)
		nodeID := "external_event:" + eventID + ":" + safeGraphPart(fmt.Sprintf("%d:%s:%s", i, evType, evText))
		rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: nodeID, Type: "external_event", Label: firstLabel(evText, evType), Data: data})
		rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: "external_agent:" + eventID, To: nodeID, Label: "stream_event"})
		for j, art := range NormalizeExternalArtifacts(data) {
			if j >= 20 {
				break
			}
			label := firstNonEmpty(art.Name, art.Path, art.URL, art.ID, "artifact")
			artID := "artifact:" + eventID + ":stream:" + safeGraphPart(label)
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: artID, Type: "artifact", Label: label, Data: externalArtifactData(art)})
			rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: nodeID, To: artID, Label: "artifact"})
		}
		if finding, ok := externalFindingFromStreamSample(evType, data); ok {
			label := firstNonEmpty(finding.Title, finding.ID, evText, "finding")
			fID := "vulnerability:" + eventID + ":stream:" + safeGraphPart(label)
			rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: fID, Type: "vulnerability", Label: label, Data: externalFindingData(finding)})
			rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: nodeID, To: fID, Label: "finding"})
			rec.addExternalFindingEvidence(eventID, fID, finding)
		}
	}
}

func (rec *GraphRecord) addExternalFindingEvidence(eventID, findingID string, finding ExternalFinding) {
	if rec == nil || strings.TrimSpace(findingID) == "" {
		return
	}
	rawURL := strings.TrimSpace(finding.URL)
	if rawURL == "" && finding.Data != nil {
		payload := externalFindingPayloadData(finding)
		rawURL = firstNonEmpty(fmtAny(payload["url"]), fmtAny(payload["endpoint"]), fmtAny(payload["request_url"]))
	}
	if rawURL == "" {
		return
	}
	reqData := externalFindingRequestData(finding, rawURL)
	reqID := "request:" + eventID + ":external_finding:" + safeGraphPart(firstNonEmpty(finding.ID, finding.Title, rawURL))
	rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: reqID, Type: "request", Label: rawURL, Data: reqData})
	rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: findingID, To: reqID, Label: "evidence_request"})
	bindRequestToFeature(rec, reqID, rawURL, eventID, "request")
	for _, p := range paramsFromEvidence(reqData) {
		paramID := "param:" + eventID + ":external:" + safeGraphPart(p)
		rec.Nodes = appendUniqueNode(rec.Nodes, GraphNode{ID: paramID, Type: "parameter", Label: p, Data: map[string]any{"source": "external_finding"}})
		rec.Edges = appendUniqueEdge(rec.Edges, GraphEdge{From: reqID, To: paramID, Label: "has_param"})
	}
	if hasResponseSignal(reqData) {
		addResponseNode(rec, reqID, eventID+":external_finding:"+safeGraphPart(reqID), reqData, finding.Evidence)
	}
}

func externalFindingRequestData(f ExternalFinding, rawURL string) map[string]any {
	out := map[string]any{
		"url":        rawURL,
		"source":     "external_finding",
		"title":      f.Title,
		"severity":   f.Severity,
		"confidence": f.Confidence,
		"evidence":   f.Evidence,
	}
	if f.Data != nil {
		payload := externalFindingPayloadData(f)
		for _, key := range []string{"method", "status", "status_code", "body_hash", "response_hash", "body_diff", "auth_seen", "cookie_seen", "auth_scheme"} {
			if v, ok := payload[key]; ok {
				out[key] = v
			}
		}
		if params, ok := payload["params"]; ok {
			out["params"] = params
		} else if params, ok := payload["parameters"]; ok {
			out["params"] = params
		}
	}
	if _, ok := out["params"]; !ok {
		if params := queryParamsFromURL(rawURL); len(params) > 0 {
			out["params"] = params
		}
	}
	return out
}

func externalFindingPayloadData(f ExternalFinding) map[string]any {
	if f.Data == nil {
		return nil
	}
	if nested, ok := f.Data["data"].(map[string]any); ok {
		out := map[string]any{}
		for k, v := range f.Data {
			if k != "data" {
				out[k] = v
			}
		}
		for k, v := range nested {
			out[k] = v
		}
		return out
	}
	return f.Data
}

func hasResponseSignal(data map[string]any) bool {
	if data == nil {
		return false
	}
	for _, key := range []string{"status", "status_code", "body_hash", "response_hash", "body_diff"} {
		if valuePresent(data[key]) {
			return true
		}
	}
	return false
}
