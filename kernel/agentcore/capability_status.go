package agentcore

import (
	"context"
	"encoding/json"
	"fmt"

	"xbai/config"
	"xbai/llm"
	models "xbai/scope"
)

type capabilityGroup struct {
	ID     string   `json:"id"`
	Name   string   `json:"name"`
	Status string   `json:"status"`
	Tools  []string `json:"tools,omitempty"`
	Notes  []string `json:"notes,omitempty"`
	Gaps   []string `json:"gaps,omitempty"`
}

func (t *CapabilityStatusTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: "xbai_capability_status", Description: "Return the security Agent capability matrix: scoped penetration testing, HTTP coverage, findings/reports, code audit, evidence, sessions, MCP, and known gaps.", Parameters: map[string]any{"type": "object", "properties": map[string]any{"include_tools": map[string]any{"type": "boolean", "description": "Include concrete model tool names for each capability group. Defaults true."}}}}
}

func (t *CapabilityStatusTool) Call(ctx context.Context, args string, sc models.Scope) (string, error) {
	var a struct {
		IncludeTools *bool `json:"include_tools"`
	}
	_ = json.Unmarshal([]byte(args), &a)
	includeTools := true
	if a.IncludeTools != nil {
		includeTools = *a.IncludeTools
	}
	report := xbaiCapabilityReport(includeTools)
	report["task_scope"] = map[string]any{
		"active_allowed":   sc.ActiveAllowed,
		"allowed_domains":  sc.AllowedDomains,
		"allowed_urls":     sc.AllowedURLs,
		"excluded_targets": sc.ExcludedTargets,
		"notes": []string{
			"The capability matrix describes implemented features, not the tools or permissions granted to this task. Use only this request's advertised tool schemas or authorized tool discovery.",
			"http_get is scoped GET reading; http_request and port_check require active_allowed=true as well as target scope and approval. An automatic/bypass approval mode does not enable active tools.",
			"Built-in HTTP tools and desktop capture tools do not require --local-tools or user-supplied host tokens. Capture access depends on the current desktop task's sharing selection.",
		},
	}
	return marshalToolJSON(report, 24000)
}

func xbaiCapabilityReport(includeTools bool) map[string]any {
	groups := []capabilityGroup{
		{ID: "advanced_runtime", Name: "Planning, child roles and optional research/context backends", Status: "implemented", Tools: []string{"enter_plan_mode", "exit_plan_mode", "monitor", "web_search", "web_fetch", "compress_context", "read_context_archive", "read_context_message"}, Notes: []string{"explicit persisted plan approval; no scope or active-authorization expansion", "read-only child presets and host-defined role tool/call limits survive nested delegation", "skills unlock only mounted tools within current visibility and approval", "bounded text-only output recovery rejects partial tool batches", "Windows Job memory limit and Linux process-group RSS/PSS guard", "owner-scoped background completion delivered at the next model turn", "public research disabled by default; CA validation and credential-origin redirect boundary", "native range compression with an opt-in provider view and private archives"}},
		{ID: "agent_runtime", Name: "Bounded concurrent agent runtime", Status: "implemented", Tools: []string{"read_tool_output", "subagent_run", "subagent_parallel", "ask_user"}, Notes: []string{"whole-batch preflight before concurrent-safe tool groups", "shared write barrier across parent and children", "loaded skill procedures survive compaction and resume", "private output paging and inherited output namespaces", "independent child JSONL sessions and model traces", "shared call/token/deadline budget including summaries", "session, subagent, prompt, model, tool-failure and Stop hooks", "token-window calibration and summary circuit breaker", "host/interactive questions retain scope and role allowlists"}},
		{
			ID:     "model_providers",
			Name:   "Multi-provider model routing",
			Status: "implemented",
			Notes:  []string{fmt.Sprintf("Pi-compatible built-in providers: %d", config.PiProviderCount()), "Ollama local adapter", "OpenAI-compatible, Anthropic-compatible, and native Gemini routing", "provider/model references and provider-scoped environment credentials", "explicit errors for OAuth/cloud transports that need an extension"},
		},
		{
			ID:     "pentest_http",
			Name:   "Scoped penetration-test HTTP surface",
			Status: "implemented",
			Tools:  []string{"http_get", "http_request", "http_analyze", "port_check"},
			Notes:  []string{"domain/URL-prefix scope with explicit exclusions", "offline full-packet and nested MIME decomposition", "query/header/cookie/form/JSON/multipart/array/nested/version/auth signals", "exact single-descriptor structured-path matching", "fail-closed request-inventory completeness", "required role/state/parameter/payload evidence context for active requests", "bounded and redacted persistence"},
		},
		{
			ID:     "pentest_coverage",
			Name:   "Penetration-test coverage planning and completion gate",
			Status: "implemented",
			Tools:  []string{"pentest_plan_update", "pentest_plan_read", "pentest_gate"},
			Notes:  []string{"immutable operator scope", "asset/feature/endpoint/role/business-state inventory", "12 parameter dimensions", "explicit endpoint-role-state-parameter-payload TestCase matrix", "cell-bound operator attestation over trusted request-response graph pairs", "operator waiver required for not-applicable items", "evidence-backed later retest gate", "resume-safe private plan store"},
		},
		{
			ID:     "security_findings",
			Name:   "Evidence-backed security findings and reports",
			Status: "implemented",
			Tools:  []string{"security_finding_add", "security_report_read"},
			Notes:  []string{"confirmed/suspected/manual_review/false_positive states", "CWE/severity/confidence", "source-trace-sink proof", "stable fingerprint and deduplication", "private JSON and Markdown"},
		},
		{
			ID:     "coding_workspace",
			Name:   "Workspace coding and file operations",
			Status: "implemented",
			Tools:  []string{"workspace_list_files", "workspace_project_inspect", "workspace_read_file", "workspace_search_text", "workspace_write_file", "workspace_apply_patch", "workspace_patch_diagnose", "workspace_patch_backup"},
			Notes:  []string{"precise patch grammar", "LINE#HASH content-anchored hashline reads and atomic edits", "project-aware search", "large-file read limits", "watcher-aware overwrite protection"},
		},
		{
			ID:     "debugger_dap",
			Name:   "Native Debug Adapter Protocol (DAP) dynamic debugging",
			Status: "implemented",
			Tools:  []string{"workspace_dap_session_start", "workspace_dap_session_request", "workspace_dap_session_inspect", "workspace_dap_session_events", "workspace_dap_session_stop", "workspace_dap_session_list"},
			Notes:  []string{"stdio and loopback TCP DAP transports", "adapter presets for dlv/go, debugpy/python, lldb-dap, gdb", "breakpoints, stepping, stack/scope/variable snapshots, evaluate, readMemory, disassemble"},
		},
		{
			ID:     "command_sessions",
			Name:   "Full-access command execution and long-running sessions",
			Status: "implemented",
			Tools:  []string{"workspace_run_command", "workspace_verify", "shell_session_start", "shell_session_read", "shell_session_write", "shell_session_wait", "shell_session_stop", "shell_session_remove", "shell_session_list", "shell_session_status", "shell_session_probe", "port_check"},
			Notes:  []string{"background process support", "ongoing output cursor", "stdin writes", "process stop/remove", "shell log archive", "port readiness wait", "one-call session output and service readiness probe"},
		},
		{
			ID:     "git_lifecycle",
			Name:   "Git review, branch, commit, push, and PR lifecycle",
			Status: "implemented",
			Tools:  []string{"git_status", "git_status_json", "git_diff_summary", "git_review", "git_stage", "git_commit", "git_push", "git_sync", "git_create_pr", "git_pr_summary", "git_branch", "git_branch_compare", "git_checkout", "git_stash", "git_log", "git_show", "git_blame", "git_conflicts", "git_remote", "git_worktree", "git_tag", "git_restore"},
		},
		{
			ID:     "threads_resume",
			Name:   "Task threads, rollout, resume, fork, handoff, and replay",
			Status: "implemented",
			Tools:  []string{"xbai_thread_list", "xbai_thread_read", "xbai_thread_update", "xbai_thread_events", "xbai_thread_fork", "xbai_thread_handoff", "xbai_thread_compare", "xbai_thread_requeue", "xbai_thread_continue_hint", "xbai_rollout_read"},
			Notes:  []string{"fork from event id", "handoff metadata", "failure requeue", "continuation hints", "tool replay sequence support"},
		},
		{
			ID:     "external_agent_sessions",
			Name:   "External agent session evidence",
			Status: "implemented",
			Tools:  []string{"external_agent_session_list", "external_agent_session_upsert", "external_agent_session_append", "external_agent_session_artifacts", "external_agent_session_result", "external_agent_session_read"},
			Notes:  []string{"normalized external event, artifact, finding, and result storage"},
		},
		{
			ID:     "evidence_chain",
			Name:   "Security evidence graph and report readiness analysis",
			Status: "implemented",
			Tools:  []string{"xbai_graph_read", "xbai_graph_search", "xbai_evidence_export", "xbai_evidence_analyze", "xbai_evidence_compare", "xbai_evidence_add"},
			Notes:  []string{"feature/request/response/parameter/vulnerability/retest graph", "chain quality score", "missing-link recommendations", "before-after diff comparison"},
		},
		{
			ID:     "memory_context",
			Name:   "Memory, context fragments, compaction, and debug context",
			Status: "implemented",
			Tools:  []string{"xbai_context_read", "xbai_context_update", "xbai_context_compact", "xbai_context_fragment_list", "xbai_context_fragment_upsert", "xbai_context_fragment_remove", "xbai_debug_read", "query_memory", "save_memory"},
			Notes:  []string{"project-scoped memory", "long-task compaction", "model/tool/evidence debug context"},
		},
		{
			ID:     "language_intelligence",
			Name:   "Language-level code intelligence",
			Status: "implemented",
			Tools:  []string{"workspace_symbols", "workspace_definition", "workspace_references", "workspace_call_graph", "workspace_go_outline", "workspace_go_definition", "workspace_go_call_graph_ast", "workspace_go_implements", "workspace_go_rename_symbol", "workspace_go_import_graph", "workspace_go_packages", "workspace_go_diagnostics", "workspace_diagnostics", "workspace_lsp_request", "workspace_lsp_session_start", "workspace_lsp_session_request", "workspace_lsp_session_stop", "workspace_lsp_session_list"},
			Notes:  []string{"text index plus Go AST and LSP sessions"},
		},
		{
			ID:     "security_code_audit",
			Name:   "White-box security code audit",
			Status: "partial",
			Notes:  []string{"entry-point and call-graph navigation", "source/trace/sink finding contract", "security audit prompt and skills", "verification and remediation workflow"},
			Gaps:   []string{"No deterministic cross-language taint engine, built-in framework source/sink catalog, or SARIF/SAST import yet"},
		},
		{
			ID:     "self_review",
			Name:   "Independent self-review and reflection",
			Status: "implemented",
			Tools:  []string{"workspace_verify", "git_review", "workspace_read_file", "workspace_search_text"},
			Notes:  []string{"read-only reviewer profile", "zero-external-process review for pentest/code-audit targets (no tests or Git)", "evidence-backed repair gate", "deterministic fallback", "JSON report and Markdown reflection", "project-scoped lessons"},
		},
		{
			ID:     "model_streaming",
			Name:   "Streaming model output and TTSR",
			Status: "implemented",
			Notes:  []string{"OpenAI Chat SSE", "Responses SSE", "Anthropic Messages SSE", "Gemini GenerateContent SSE", "Time-Traveling Stream Rules (TTSR) mid-stream abort, rollback, and corrective retry", "JSONL model_delta events", "non-stream fallback"},
		},
		{
			ID:     "local_executable_tools",
			Name:   "Workspace-local executable tool protocol",
			Status: "implemented",
			Notes:  []string{"explicit --local-tools opt-in", "Go scaffold/build/list/test CLI", "direct process execution without a shell", "versioned bounded JSON stdin/stdout", "mandatory exec effect", "scope forwarding", "credential-filtered environment", "workspace/symlink/identity/SHA-256 checks", "Job Object or process-group timeout cleanup"},
		},
		{
			ID:     "mcp_transport",
			Name:   "MCP transport and runtime management",
			Status: "partial",
			Notes:  []string{"CLI list/add/enable/disable/test", "stdio, legacy SSE, and Streamable HTTP", "environment-backed Bearer authentication", "startup approval", "recursive embedded URL/raw HTTP scope checks", "unknown effect retained for security-mode extension calls", "bounded redacted tool output and stdio frames", "private runtime store"},
			Gaps: []string{
				"OAuth authorization flows are not implemented",
				"Standalone server SSE GET, Last-Event-ID resumption, and server-initiated requests/notifications (including tools/list_changed refresh) are not implemented",
				"An expired Streamable HTTP session requires an MCP restart or a new task; side-effecting calls are never replayed automatically",
			},
		},
	}
	statusCounts := map[string]int{}
	var remaining []map[string]any
	for _, group := range groups {
		statusCounts[group.Status]++
		if len(group.Gaps) > 0 {
			remaining = append(remaining, map[string]any{"id": group.ID, "name": group.Name, "gaps": group.Gaps})
		}
	}
	if !includeTools {
		for i := range groups {
			groups[i].Tools = nil
		}
	}
	return map[string]any{
		"summary": map[string]any{
			"groups":       len(groups),
			"implemented":  statusCounts["implemented"],
			"partial":      statusCounts["partial"],
			"known_gaps":   len(remaining),
			"core_message": "The Go CLI is an authorized penetration-testing Agent with scoped HTTP analysis, durable coverage gates, evidence-backed findings/reports, white-box code audit, sessions, and MCP integration; it has no web frontend.",
		},
		"groups":    groups,
		"remaining": remaining,
	}
}

// CapabilityReport exposes the same bounded matrix to host CLIs and other
// integrations without requiring them to construct an internal runtime tool.
// The returned value contains no credentials or workspace contents.
func CapabilityReport(includeTools bool) map[string]any {
	return xbaiCapabilityReport(includeTools)
}
