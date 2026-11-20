package agentcore

import (
	"encoding/json"
	"strings"
)

func externalEvidenceData(text string) map[string]any {
	data := map[string]any{}
	var root map[string]any
	if json.Unmarshal([]byte(text), &root) != nil {
		return data
	}
	for _, key := range []string{"id", "status", "endpoint", "method", "archived_events", "archived_artifacts", "archived_result"} {
		if v, ok := root[key]; ok {
			data[key] = v
		}
	}
	if body := strings.TrimSpace(fmtAny(root["body"])); body != "" {
		var v any
		if json.Unmarshal([]byte(body), &v) == nil {
			if arts := NormalizeExternalArtifacts(v); len(arts) > 0 {
				data["artifact_count"] = len(arts)
			}
			if res := NormalizeExternalResult(v); res != nil {
				data["result_status"] = res.Status
				data["result_summary"] = res.Summary
				data["finding_count"] = len(res.Findings)
			}
		}
	}
	return data
}

func externalArtifactsFromToolJSON(text string) []ExternalArtifact {
	var root map[string]any
	if json.Unmarshal([]byte(text), &root) != nil {
		return nil
	}
	var out []ExternalArtifact
	out = append(out, NormalizeExternalArtifacts(root)...)
	if body := strings.TrimSpace(fmtAny(root["body"])); body != "" {
		out = append(out, NormalizeExternalArtifacts(body)...)
	}
	if res := externalResultFromToolJSON(text); res != nil {
		out = append(out, res.Artifacts...)
	}
	return out
}

func externalResultFromToolJSON(text string) *ExternalResult {
	var root map[string]any
	if json.Unmarshal([]byte(text), &root) != nil {
		return nil
	}
	if body := strings.TrimSpace(fmtAny(root["body"])); body != "" {
		if res := NormalizeExternalResult(body); res != nil {
			return res
		}
	}
	if res := NormalizeExternalResult(root); res != nil && (res.Summary != "" || res.Status != "" || len(res.Findings) > 0 || len(res.Artifacts) > 0) {
		return res
	}
	return nil
}

func externalStreamSamplesFromToolJSON(text string) []map[string]any {
	var root map[string]any
	if json.Unmarshal([]byte(text), &root) != nil {
		return nil
	}
	var out []map[string]any
	for _, key := range []string{"sample_events", "events"} {
		for _, m := range anyMapSlice(root[key]) {
			out = append(out, m)
		}
	}
	return out
}

func externalStreamSampleData(sample map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range sample {
		out[k] = v
	}
	if data, ok := sample["data"].(map[string]any); ok {
		for k, v := range data {
			if _, exists := out[k]; !exists {
				out[k] = v
			}
		}
		if raw, ok := data["raw"].(map[string]any); ok {
			for k, v := range raw {
				if _, exists := out[k]; !exists {
					out[k] = v
				}
			}
		}
	}
	return out
}

func externalFindingFromStreamSample(evType string, data map[string]any) (ExternalFinding, bool) {
	typ := strings.ToLower(strings.TrimSpace(evType))
	if typ == "" {
		typ = strings.ToLower(firstNonEmpty(fmtAny(data["type"]), fmtAny(data["kind"])))
	}
	looksFinding := strings.Contains(typ, "finding") || strings.Contains(typ, "vulnerability") || strings.Contains(typ, "issue") || strings.Contains(typ, "alert")
	if !looksFinding {
		if _, ok := data["severity"]; ok {
			looksFinding = valuePresent(data["title"]) || valuePresent(data["url"]) || valuePresent(data["evidence"])
		}
	}
	if !looksFinding {
		return ExternalFinding{}, false
	}
	if nested, ok := data["finding"].(map[string]any); ok {
		data = nested
	}
	if nested, ok := data["vulnerability"].(map[string]any); ok {
		data = nested
	}
	return externalFindingFromMap(data), true
}

func externalArtifactData(art ExternalArtifact) map[string]any {
	return map[string]any{
		"id": art.ID, "kind": art.Kind, "name": art.Name, "path": art.Path, "url": art.URL,
		"mime": art.MIME, "size": art.Size, "sha256": art.SHA256, "summary": art.Summary,
	}
}

func externalResultData(res ExternalResult) map[string]any {
	return map[string]any{"status": res.Status, "summary": res.Summary, "findings": len(res.Findings), "artifacts": len(res.Artifacts), "metrics": res.Metrics}
}

func externalFindingData(f ExternalFinding) map[string]any {
	return map[string]any{"id": f.ID, "title": f.Title, "severity": f.Severity, "url": f.URL, "evidence": f.Evidence, "confidence": f.Confidence, "data": f.Data}
}

func mapStringToAny(in map[string]string) map[string]any {
	out := make(map[string]any, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

func fmtAny(v any) string {
	if v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	default:
		b, err := json.Marshal(t)
		if err == nil {
			return strings.Trim(string(b), `"`)
		}
		return ""
	}
}
