package agentcore

import (
	"encoding/json"
	"net/url"
	"strings"
)

func browserEvidenceData(text string) map[string]any {
	data := map[string]any{}
	var root map[string]any
	if json.Unmarshal([]byte(text), &root) != nil {
		return data
	}
	for _, key := range []string{"action", "profile", "url", "title", "selector", "download_dir"} {
		if s := strings.TrimSpace(fmtAny(root[key])); s != "" {
			data[key] = s
		}
	}
	params := map[string]bool{}
	addURL := func(raw string) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return
		}
		if u, err := url.Parse(raw); err == nil {
			for k := range u.Query() {
				if strings.TrimSpace(k) != "" {
					params[k] = true
				}
			}
		}
	}
	addURL(fmtAny(root["url"]))
	if keys, ok := root["values_keys"].([]any); ok {
		for _, key := range keys {
			if s := strings.TrimSpace(fmtAny(key)); s != "" {
				params[s] = true
			}
		}
	}
	if filled, ok := root["filled"].([]any); ok {
		data["filled_count"] = len(filled)
		var selectors []string
		for _, it := range filled {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			if s := strings.TrimSpace(fmtAny(m["key"])); s != "" {
				params[s] = true
			}
			if s := strings.TrimSpace(fmtAny(m["selector"])); s != "" {
				selectors = append(selectors, s)
			}
		}
		if len(selectors) > 0 {
			data["filled_selectors"] = selectors
		}
	}
	if cookies, ok := root["cookies"].([]any); ok {
		data["cookies_count"] = len(cookies)
	}
	if files, ok := root["files"].([]any); ok {
		data["download_count"] = len(files)
		var downloads []map[string]string
		for _, it := range files {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			downloads = append(downloads, map[string]string{
				"name": fmtAny(m["name"]),
				"path": fmtAny(m["path"]),
				"size": fmtAny(m["size"]),
			})
		}
		data["downloads"] = downloads
	}
	if storage, ok := root["storage"].(map[string]any); ok {
		for _, key := range []string{"url", "title"} {
			if _, exists := data[key]; !exists {
				if s := strings.TrimSpace(fmtAny(storage[key])); s != "" {
					data[key] = s
				}
			}
		}
		var keys []string
		for _, storeName := range []string{"local_storage", "session_storage"} {
			if store, ok := storage[storeName].(map[string]any); ok {
				for key := range store {
					if strings.TrimSpace(key) != "" {
						keys = append(keys, storeName+":"+key)
					}
				}
			}
		}
		if len(keys) > 0 {
			data["storage_keys"] = keys
		}
	}
	if dom, ok := root["dom"].(map[string]any); ok {
		for _, key := range []string{"url", "title"} {
			if _, exists := data[key]; !exists {
				if s := strings.TrimSpace(fmtAny(dom[key])); s != "" {
					data[key] = s
				}
			}
		}
	}
	if actions, ok := root["actions"].([]any); ok {
		var actionable []map[string]string
		for _, it := range actions {
			m, ok := it.(map[string]any)
			if !ok {
				continue
			}
			item := map[string]string{}
			for _, key := range []string{"feature", "feature_reason", "parameter", "selector", "selector_quality", "risk", "risk_reason", "kind", "text", "label", "name", "type", "href", "form_action", "form_method"} {
				if s := strings.TrimSpace(fmtAny(m[key])); s != "" {
					item[key] = s
				}
			}
			if len(item) == 0 {
				continue
			}
			actionable = append(actionable, item)
			if p := strings.TrimSpace(item["parameter"]); p != "" && p != "text" {
				params[p] = true
			}
		}
		if len(actionable) > 0 {
			data["actionable_features"] = actionable
		}
	}
	if network, ok := root["network"].(map[string]any); ok {
		for _, key := range []string{"url", "title"} {
			if _, exists := data[key]; !exists {
				if s := strings.TrimSpace(fmtAny(network[key])); s != "" {
					data[key] = s
				}
			}
		}
		var reqs []map[string]string
		if resources, ok := network["resources"].([]any); ok {
			for _, it := range resources {
				m, ok := it.(map[string]any)
				if !ok {
					continue
				}
				name := strings.TrimSpace(fmtAny(m["name"]))
				if name == "" {
					continue
				}
				addURL(name)
				reqs = append(reqs, map[string]string{
					"url":               name,
					"initiator_type":    fmtAny(m["initiator_type"]),
					"duration_ms":       fmtAny(m["duration_ms"]),
					"transfer_size":     fmtAny(m["transfer_size"]),
					"next_hop_protocol": fmtAny(m["next_hop_protocol"]),
				})
			}
		}
		if len(reqs) > 0 {
			data["browser_resource_requests"] = reqs
		}
	}
	if len(params) > 0 {
		out := make([]string, 0, len(params))
		for p := range params {
			out = append(out, p)
		}
		data["params"] = out
	}
	return data
}

func paramsFromEvidence(data map[string]any) []string {
	var out []string
	if ps, ok := data["params"].([]string); ok {
		return ps
	}
	if xs, ok := data["params"].([]any); ok {
		for _, x := range xs {
			if s, ok := x.(string); ok && s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

func browserResourceRequests(data map[string]any) []map[string]string {
	if xs, ok := data["browser_resource_requests"].([]map[string]string); ok {
		return xs
	}
	return nil
}

func browserDownloads(data map[string]any) []map[string]string {
	if xs, ok := data["downloads"].([]map[string]string); ok {
		return xs
	}
	return nil
}

func browserActionableFeatures(data map[string]any) []map[string]string {
	if xs, ok := data["actionable_features"].([]map[string]string); ok {
		return xs
	}
	return nil
}
