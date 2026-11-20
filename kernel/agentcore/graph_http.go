package agentcore

import (
	"encoding/json"
	"net"
	"net/url"
	"regexp"
	"sort"
	"strings"
)

func httpEvidenceData(text string) map[string]any {
	data := map[string]any{}
	requestPrefix, responseEnvelope, ok := trustedHTTPEnvelope(text)
	if !ok {
		return data
	}
	if m := regexp.MustCompile(`(?im)^request:\s*([A-Z]+)\s+(https?://[^\s"']+)`).FindStringSubmatch(requestPrefix); len(m) == 3 {
		data["method"] = strings.ToUpper(strings.TrimSpace(m[1]))
		data["url"] = strings.TrimSpace(m[2])
	}
	if m := regexp.MustCompile(`(?im)^status:\s*(\d{3})\s*$`).FindStringSubmatch(responseEnvelope); len(m) == 2 {
		data["status"] = m[1]
	}
	lowerEnvelope := strings.ToLower(responseEnvelope)
	if strings.Contains(lowerEnvelope, "set-cookie:") || strings.Contains(lowerEnvelope, "cookie:") {
		data["cookie_seen"] = true
	}
	if strings.Contains(lowerEnvelope, "authorization:") || strings.Contains(lowerEnvelope, "www-authenticate:") || strings.Contains(lowerEnvelope, "bearer ") {
		data["auth_seen"] = true
	}
	if strings.Contains(lowerEnvelope, "bearer ") {
		data["auth_scheme"] = "bearer"
	} else if strings.Contains(lowerEnvelope, "authorization: basic") || strings.Contains(lowerEnvelope, "www-authenticate: basic") {
		data["auth_scheme"] = "basic"
	}
	if hash := responseBodyHash(text); hash != "" {
		data["body_hash"] = hash
	}
	if m := regexp.MustCompile(`https?://[^\s"']+`).FindString(requestPrefix); m != "" && strings.TrimSpace(fmtAny(data["url"])) == "" {
		data["url"] = m
	}
	if raw := strings.TrimSpace(fmtAny(data["url"])); raw != "" {
		if u, err := url.Parse(raw); err == nil {
			var params []string
			for k := range u.Query() {
				params = append(params, k)
			}
			sort.Strings(params)
			data["params"] = params
		}
	}
	if match := regexp.MustCompile(`(?im)^request_parameters:\s*([^\r\n]+)`).FindStringSubmatch(requestPrefix); len(match) == 2 {
		set := map[string]struct{}{}
		if existing, ok := data["params"].([]string); ok {
			for _, name := range existing {
				set[name] = struct{}{}
			}
		}
		for _, name := range strings.Split(match[1], ",") {
			if name = strings.TrimSpace(name); name != "" {
				set[name] = struct{}{}
			}
		}
		parameters := make([]string, 0, len(set))
		for name := range set {
			parameters = append(parameters, name)
		}
		sort.Strings(parameters)
		data["params"] = parameters
	}
	if match := regexp.MustCompile(`(?im)^request_parameter_inventory:\s*(\[[^\r\n]*\])`).FindStringSubmatch(requestPrefix); len(match) == 2 {
		var inventory []map[string]any
		if json.Unmarshal([]byte(match[1]), &inventory) == nil {
			data["parameter_inventory"] = inventory
		}
	}
	if match := regexp.MustCompile(`(?im)^request_parameter_inventory_complete:\s*(true|false)\s*$`).FindStringSubmatch(requestPrefix); len(match) == 2 {
		data["parameter_inventory_complete"] = strings.EqualFold(match[1], "true")
	}
	if match := regexp.MustCompile(`(?im)^request_parameter_inventory_errors:\s*(\[[^\r\n]*\])`).FindStringSubmatch(requestPrefix); len(match) == 2 {
		var errorCodes []string
		if json.Unmarshal([]byte(match[1]), &errorCodes) == nil {
			data["parameter_inventory_errors"] = errorCodes
		}
	}
	if match := regexp.MustCompile(`(?im)^evidence_context:\s*(\{[^\r\n]*\})`).FindStringSubmatch(requestPrefix); len(match) == 2 {
		var context map[string]any
		if json.Unmarshal([]byte(match[1]), &context) == nil {
			for key, value := range context {
				data["asserted_"+key] = value
			}
		}
	}
	return data
}

func trustedHTTPEnvelope(text string) (requestPrefix, responseEnvelope string, ok bool) {
	bodyMarker := regexp.MustCompile(`(?im)^body \(truncated\):[ \t]*\r?$`).FindStringIndex(text)
	if bodyMarker == nil {
		return "", "", false
	}
	envelope := text[:bodyMarker[0]]
	statusLine := regexp.MustCompile(`(?im)^status:\s*[0-9]{3}[ \t]*\r?$`).FindStringIndex(envelope)
	if statusLine == nil {
		return "", "", false
	}
	return envelope[:statusLine[0]], envelope[statusLine[0]:], true
}

func httpAnalysisEvidenceData(text string) map[string]any {
	data := map[string]any{}
	var root map[string]any
	if json.Unmarshal([]byte(text), &root) != nil {
		return data
	}
	for _, key := range []string{"method", "scheme", "host", "port", "protocol", "path", "raw_path"} {
		if value := strings.TrimSpace(fmtAny(root[key])); value != "" {
			data[key] = value
		}
	}
	host := strings.TrimSpace(fmtAny(root["host"]))
	if port := strings.TrimSpace(fmtAny(root["port"])); host != "" && port != "" {
		host = net.JoinHostPort(strings.Trim(host, "[]"), port)
	}
	if scheme := strings.TrimSpace(fmtAny(root["scheme"])); scheme != "" && host != "" {
		data["url"] = scheme + "://" + host + firstNonEmpty(strings.TrimSpace(fmtAny(root["raw_path"])), strings.TrimSpace(fmtAny(root["path"])), "/")
	}
	if names, ok := root["parameter_names"].([]any); ok {
		parameters := make([]string, 0, len(names))
		for _, value := range names {
			if name := strings.TrimSpace(fmtAny(value)); name != "" {
				parameters = append(parameters, name)
			}
		}
		sort.Strings(parameters)
		data["params"] = parameters
	}
	if auth, ok := root["authentication_parameters"].([]any); ok && len(auth) > 0 {
		data["auth_seen"] = true
		data["auth_parameter_count"] = len(auth)
	}
	if versions, ok := root["version_like_parameters"].([]any); ok && len(versions) > 0 {
		data["version_parameter_count"] = len(versions)
	}
	if limits, ok := root["limits"].(map[string]any); ok {
		for _, key := range []string{"parameters_observed", "parameters_emitted", "parameter_limit_reached", "values_truncated"} {
			if value, exists := limits[key]; exists {
				data[key] = value
			}
		}
	}
	if parseErrors, ok := root["parse_errors"].([]any); ok {
		data["parse_error_count"] = len(parseErrors)
	}
	return data
}
