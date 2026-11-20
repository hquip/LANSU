package agentcore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/url"
	"sort"
	"strings"
)

func graphIntFromAny(v any) int {
	switch t := v.(type) {
	case int:
		return t
	case int64:
		return int(t)
	case float64:
		return int(t)
	case json.Number:
		i, _ := t.Int64()
		return int(i)
	default:
		return 0
	}
}

func changedBool(diff map[string]any, key string) bool {
	m, ok := diff[key].(map[string]any)
	if !ok {
		return false
	}
	return truthy(m["changed"])
}

func changedDataKeys(left, right map[string]any) []string {
	seen := map[string]bool{}
	for k := range left {
		seen[k] = true
	}
	for k := range right {
		seen[k] = true
	}
	var out []string
	for k := range seen {
		if fmtAny(left[k]) != fmtAny(right[k]) {
			out = append(out, k)
		}
	}
	sort.Strings(out)
	return out
}

func compareStringSets(left, right []string) map[string]any {
	lm := map[string]bool{}
	rm := map[string]bool{}
	for _, x := range left {
		x = strings.TrimSpace(x)
		if x != "" {
			lm[x] = true
		}
	}
	for _, x := range right {
		x = strings.TrimSpace(x)
		if x != "" {
			rm[x] = true
		}
	}
	var added, removed, common []string
	for x := range rm {
		if !lm[x] {
			added = append(added, x)
		} else {
			common = append(common, x)
		}
	}
	for x := range lm {
		if !rm[x] {
			removed = append(removed, x)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(common)
	return map[string]any{"added": added, "removed": removed, "common": common}
}

func queryParamsFromURL(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil
	}
	var out []string
	for k := range u.Query() {
		out = append(out, k)
	}
	return out
}

func queryParamValuesFromURL(raw string) map[string][]string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil
	}
	out := map[string][]string{}
	for key, values := range u.Query() {
		if strings.TrimSpace(key) == "" {
			continue
		}
		cp := append([]string{}, values...)
		sort.Strings(cp)
		out[key] = cp
	}
	return out
}

func compareQueryParamValues(leftURL, rightURL string) map[string]any {
	left := queryParamValuesFromURL(leftURL)
	right := queryParamValuesFromURL(rightURL)
	keys := map[string]bool{}
	for key := range left {
		keys[key] = true
	}
	for key := range right {
		keys[key] = true
	}
	var added, removed []string
	var changed []map[string]any
	var unchanged []string
	for key := range keys {
		lv, lok := left[key]
		rv, rok := right[key]
		switch {
		case !lok && rok:
			added = append(added, key)
		case lok && !rok:
			removed = append(removed, key)
		case !stringSlicesEqual(lv, rv):
			changed = append(changed, map[string]any{"name": key, "left": redactParamValues(key, lv), "right": redactParamValues(key, rv)})
		default:
			unchanged = append(unchanged, key)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	sort.Strings(unchanged)
	sort.Slice(changed, func(i, j int) bool { return fmtAny(changed[i]["name"]) < fmtAny(changed[j]["name"]) })
	return map[string]any{"added": added, "removed": removed, "changed": changed, "unchanged": unchanged}
}

func redactParamValues(name string, values []string) []string {
	name = strings.ToLower(strings.TrimSpace(name))
	sensitive := strings.Contains(name, "token") || strings.Contains(name, "secret") || strings.Contains(name, "pass") || strings.Contains(name, "key") || strings.Contains(name, "auth")
	out := make([]string, 0, len(values))
	for _, v := range values {
		if sensitive && strings.TrimSpace(v) != "" {
			out = append(out, "<redacted:"+shortHash(v)+">")
			continue
		}
		out = append(out, clampString(v, 120))
	}
	return out
}

func authContext(data map[string]any) map[string]string {
	out := map[string]string{}
	if truthy(data["auth_seen"]) || valuePresent(data["auth"]) || valuePresent(data["authorization"]) {
		out["auth_seen"] = "true"
	}
	if s := strings.TrimSpace(fmtAny(data["auth_scheme"])); s != "" {
		out["auth_scheme"] = strings.ToLower(s)
	}
	if truthy(data["cookie_seen"]) || valuePresent(data["cookies_count"]) {
		out["cookie_seen"] = "true"
	}
	if s := strings.TrimSpace(fmtAny(data["role"])); s != "" {
		out["role"] = clampString(s, 80)
	}
	if s := strings.TrimSpace(fmtAny(data["profile"])); s != "" {
		out["profile"] = clampString(s, 80)
	}
	return out
}

func responseBodyHash(text string) string {
	lower := strings.ToLower(text)
	idx := strings.Index(lower, "body (truncated):")
	if idx < 0 {
		return ""
	}
	body := strings.TrimSpace(text[idx+len("body (truncated):"):])
	if body == "" {
		return ""
	}
	return shortHash(body)
}

func shortHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])[:16]
}

func stringSlicesEqual(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}

func stringMapEqual(left, right map[string]string) bool {
	if len(left) != len(right) {
		return false
	}
	for key, lv := range left {
		if right[key] != lv {
			return false
		}
	}
	return true
}

func valuePresent(v any) bool {
	switch t := v.(type) {
	case nil:
		return false
	case string:
		return strings.TrimSpace(t) != "" && strings.TrimSpace(t) != "0"
	case int:
		return t != 0
	case int64:
		return t != 0
	case float64:
		return t != 0
	case bool:
		return t
	default:
		return true
	}
}

func truthy(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		s := strings.ToLower(strings.TrimSpace(t))
		return s == "true" || s == "1" || s == "yes" || s == "on"
	case int:
		return t != 0
	case float64:
		return t != 0
	default:
		return false
	}
}

func anyStringSlice(v any) []string {
	switch t := v.(type) {
	case []string:
		return t
	case []any:
		var out []string
		for _, x := range t {
			if s := strings.TrimSpace(fmtAny(x)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}

func anyMapSlice(v any) []map[string]any {
	switch t := v.(type) {
	case []map[string]any:
		return t
	case []any:
		var out []map[string]any
		for _, x := range t {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	default:
		return nil
	}
}

func graphDataText(data map[string]any) string {
	if len(data) == 0 {
		return ""
	}
	b, _ := json.Marshal(data)
	return string(b)
}

func reverseEdgeLabel(label string) string {
	if label == "" {
		return "related"
	}
	return "reverse:" + label
}

func evidenceChainSummary(nodes []GraphNode, edges []GraphEdge) map[string]any {
	counts := map[string]int{}
	for _, n := range nodes {
		counts[n.Type]++
	}
	score, missing := evidenceCoverage(nodes)
	return map[string]any{"node_count": len(nodes), "edge_count": len(edges), "types": counts, "coverage_score": score, "missing_core": missing}
}
