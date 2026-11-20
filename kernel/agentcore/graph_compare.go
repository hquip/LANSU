package agentcore

import (
	"strings"
)

func compareEvidenceData(left, right map[string]any) map[string]any {
	diff := map[string]any{}
	leftStatus := firstNonEmpty(fmtAny(left["status"]), fmtAny(left["status_code"]))
	rightStatus := firstNonEmpty(fmtAny(right["status"]), fmtAny(right["status_code"]))
	if leftStatus != "" || rightStatus != "" {
		diff["status"] = map[string]any{"left": leftStatus, "right": rightStatus, "changed": leftStatus != rightStatus}
	}
	leftURL := fmtAny(left["url"])
	rightURL := fmtAny(right["url"])
	if leftURL != "" || rightURL != "" {
		diff["url"] = map[string]any{"left": leftURL, "right": rightURL, "changed": leftURL != rightURL}
		diff["params"] = compareStringSets(queryParamsFromURL(leftURL), queryParamsFromURL(rightURL))
		diff["param_values"] = compareQueryParamValues(leftURL, rightURL)
	}
	leftMethod := strings.ToUpper(fmtAny(left["method"]))
	rightMethod := strings.ToUpper(fmtAny(right["method"]))
	if leftMethod != "" || rightMethod != "" {
		diff["method"] = map[string]any{"left": leftMethod, "right": rightMethod, "changed": leftMethod != rightMethod}
	}
	lp := paramsFromEvidence(left)
	rp := paramsFromEvidence(right)
	if len(lp) > 0 || len(rp) > 0 {
		diff["evidence_params"] = compareStringSets(lp, rp)
	}
	leftCookie := truthy(left["cookie_seen"]) || valuePresent(left["cookies_count"])
	rightCookie := truthy(right["cookie_seen"]) || valuePresent(right["cookies_count"])
	diff["cookie_signal"] = map[string]any{"left": leftCookie, "right": rightCookie, "changed": leftCookie != rightCookie}
	leftAuth := truthy(left["auth_seen"]) || valuePresent(left["auth"]) || valuePresent(left["authorization"])
	rightAuth := truthy(right["auth_seen"]) || valuePresent(right["auth"]) || valuePresent(right["authorization"])
	diff["auth_signal"] = map[string]any{"left": leftAuth, "right": rightAuth, "changed": leftAuth != rightAuth}
	leftAuthCtx := authContext(left)
	rightAuthCtx := authContext(right)
	if len(leftAuthCtx) > 0 || len(rightAuthCtx) > 0 {
		diff["auth_context"] = map[string]any{"left": leftAuthCtx, "right": rightAuthCtx, "changed": !stringMapEqual(leftAuthCtx, rightAuthCtx)}
	}
	for _, key := range []string{"body_hash", "sha256", "response_hash", "summary", "evidence"} {
		lv := fmtAny(left[key])
		rv := fmtAny(right[key])
		if lv != "" || rv != "" {
			diff[key] = map[string]any{"left": lv, "right": rv, "changed": lv != rv}
		}
	}
	diff["changed_keys"] = changedDataKeys(left, right)
	diff["quality_score"] = compareQualityScore(diff)
	return diff
}

func compareEvidenceAdvice(diff map[string]any) []string {
	var out []string
	score := 0.0
	if v, ok := diff["quality_score"].(float64); ok {
		score = v
	}
	if changedBool(diff, "status") {
		out = append(out, "Status changed; capture both response bodies or business codes to explain the behavior change.")
	}
	if changedBool(diff, "method") {
		out = append(out, "HTTP method changed; preserve both raw requests because method switches often alter authorization and business logic.")
	}
	if changedBool(diff, "auth_signal") || changedBool(diff, "cookie_signal") {
		out = append(out, "Auth/cookie signal changed; preserve request headers/session context for the evidence chain.")
	}
	if changedBool(diff, "auth_context") {
		out = append(out, "Auth context changed; keep token/cookie presence, role, or profile notes with the request packets.")
	}
	if params, ok := diff["params"].(map[string]any); ok && (len(anyStringSlice(params["added"])) > 0 || len(anyStringSlice(params["removed"])) > 0) {
		out = append(out, "URL parameters changed; connect the changed parameter to response or authorization behavior.")
	}
	if params, ok := diff["param_values"].(map[string]any); ok && len(anyMapSlice(params["changed"])) > 0 {
		out = append(out, "Parameter values changed; explain which value change triggered the response or permission difference.")
	}
	if params, ok := diff["evidence_params"].(map[string]any); ok && (len(anyStringSlice(params["added"])) > 0 || len(anyStringSlice(params["removed"])) > 0) {
		out = append(out, "Evidence parameters changed; attach exact request packets for both sides.")
	}
	if changedBool(diff, "body_hash") || changedBool(diff, "response_hash") {
		out = append(out, "Response body changed; keep body hash plus a small redacted excerpt or business-code diff.")
	}
	if score < 0.4 {
		out = append(out, "Difference evidence is weak; add status/body/header/auth/cookie/parameter before-and-after nodes.")
	}
	if len(out) == 0 {
		out = append(out, "Evidence comparison has enough structural signals; add a short judgment reason and retest result if not already present.")
	}
	return out
}

func compareQualityScore(diff map[string]any) float64 {
	score := 0.0
	for _, key := range []string{"status", "method", "url", "cookie_signal", "auth_signal", "auth_context", "body_hash", "sha256", "response_hash", "summary", "evidence"} {
		if changedBool(diff, key) {
			score += 0.12
		}
	}
	if len(anyStringSlice(diff["changed_keys"])) > 0 {
		score += 0.1
	}
	if m, ok := diff["params"].(map[string]any); ok && (len(anyStringSlice(m["added"])) > 0 || len(anyStringSlice(m["removed"])) > 0) {
		score += 0.12
	}
	if m, ok := diff["evidence_params"].(map[string]any); ok && (len(anyStringSlice(m["added"])) > 0 || len(anyStringSlice(m["removed"])) > 0) {
		score += 0.12
	}
	if m, ok := diff["param_values"].(map[string]any); ok && len(anyMapSlice(m["changed"])) > 0 {
		score += 0.16
	}
	if score > 1 {
		return 1
	}
	return score
}
