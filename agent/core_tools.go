package agent

// CoreAlwaysVisibleTools is the single source of truth for high-frequency core
// tools that must stay DIRECTLY visible (inline wire schema) to Agent/Worker and
// are never withheld behind SearchExtraTools/ExecuteExtraTool.
//
// Rationale: schema deferral saves prompt tokens for low-frequency specialty
// tools, but for tools an agent needs almost every turn it backfires — the model
// burns a SearchExtraTools+ExecuteExtraTool round-trip per use (measured up to 91
// idle SearchExtraTools retrievals in a single eval round). Keeping these inline
// eliminates that churn.
//
// KV-cache: this set is static and deterministic, so the visible tool set no
// longer toggles mid-run (phase deferral stops dropping/re-adding them), and the
// name-sorted wire order (llm.canonicalToolSpecs) stays byte-stable across turns
// and rounds — preserving the prompt-cache prefix.
//
// Authorization is unaffected: inline and deferred tools execute through the
// identical Runner.executeCall path (RunBeforeTool + each tool's own scope check),
// so URLInScope, the asset gate and approval still run exactly as before. Making a
// tool inline changes only where its schema sits, never whether a gate fires.
var CoreAlwaysVisibleTools = map[string]bool{
	// Finding validation / independent verification — core workflow bookkeeping
	// used throughout every run; previously toggled mid-run by phase deferral,
	// which broke the KV prefix.
	"submit_finding_validation": true,
	"get_finding_validation":    true,
	"verify_claim_fresh_eye":    true,
	// Vulnerability intelligence lookups — consulted constantly during
	// fingerprint→verify flows; small schemas, high call frequency.
	"search_vulns":           true,
	"search_recent_critical": true,
	"get_vuln":               true,
	"get_poc":                true,
	// Out-of-band detection — core signal for injection/SSRF verification.
	"oast_register":  true,
	"oast_poll":      true,
	"dnslog_observe": true,
	// Deterministic offline JS/API bundle static extractor (reduces context waste).
	"extract_js_api_summary": true,
	// Reusable-secret capture & triage — one-step persist/update into the
	// task_loot / task_intelligence stores at discovery or verification time.
	"record_loot":         true,
	"list_loot":           true,
	"update_loot":         true,
	"update_intelligence": true,
	// High-frequency task coordination & recording diagnostics explicitly referenced
	// in system prompts; deferring them causes repeated invalid-tool-batch rejections.
	"capture_status":            true,
	"research_list_pending":     true,
	"research_dispatch_pending": true,
	"get_worker_trace":          true,
}

// IsCoreAlwaysVisibleTool reports whether a tool must stay inline-visible and
// therefore must never be added to any deferred/withheld set.
func IsCoreAlwaysVisibleTool(name string) bool {
	return CoreAlwaysVisibleTools[name]
}
