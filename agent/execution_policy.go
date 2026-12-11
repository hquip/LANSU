package agent

import (
	"strings"

	actool "xbai/tool"
)

// Auto operates the platform through typed control tools. Neither database
// bindings nor a resumed transcript may give it a host shell or target tools.
var autoControlTools = map[string]bool{
	"Skill": true,
	"list_delegation_agents": true, "delegate_agent": true, "get_agent_result": true, "wait_agent_result": true,
	"list_tasks": true, "list_llm_profiles": true, "spawn_task": true,
	"start_agent_task": true, "get_agent_task": true, "request_agent_task_review": true,
	"get_agent_task_analysis":   true,
	"list_agent_task_materials": true,
	"wait_agent_updates":        true,
	"start_agent_task_step":     true, "get_agent_task_step": true,
	"control_agent_task_step": true,
	"delegate_task_analysis":  true,
	"steer_agent_task":        true,
	"continue_agent_task":     true, "stop_agent_task": true, "capture_status": true,
	"pause_task": true, "get_task_graph": true, "list_task_findings": true,
	"add_task_hint": true, "get_task_worker_trace": true,
	"list_task_worker_traces": true, "search_task_worker_traces": true,
	"get_task_node_detail": true, "update_finding_report": true,
	"get_finding_traffic": true, "bind_finding_traffic": true,
	"create_skill": true, "update_skill_file": true,
	"create_custom_tool": true, "update_custom_tool": true,
	"create_mcp": true, "update_mcp": true, "delete_assets_by_host": true,
}

func filterDeferredByTools(tools []actool.Tool, def DeferredInfo) DeferredInfo {
	names := make(map[string]bool, len(tools))
	for _, t := range tools {
		names[t.Spec().Name] = true
	}
	filter := func(values []string) []string {
		out := make([]string, 0, len(values))
		for _, name := range values {
			if names[name] {
				out = append(out, name)
			}
		}
		return out
	}
	def.Deferred = filter(def.Deferred)
	def.GlobalNames = filter(def.GlobalNames)
	return def
}

func enforceAgentRole(key string, tools []actool.Tool, def DeferredInfo) ([]actool.Tool, DeferredInfo) {
	if key == "claude_sdk" {
		allowed := make([]actool.Tool, 0, len(tools))
		for _, t := range tools {
			name := t.Spec().Name
			if name == "Bash" || name == "WebFetch" || strings.HasPrefix(strings.ToLower(name), "shell_") {
				continue
			}
			allowed = append(allowed, t)
		}
		return allowed, filterDeferredByTools(allowed, def)
	}
	if key != "auto" {
		// Always drop deferred/global tool names that were removed by ToolResolve
		// (disabled or unbound in DB) so they are never advertised in the prompt.
		return tools, filterDeferredByTools(tools, def)
	}
	allowed := make([]actool.Tool, 0, len(tools))
	for _, t := range tools {
		if autoControlTools[t.Spec().Name] {
			allowed = append(allowed, t)
		}
	}
	return allowed, filterDeferredByTools(allowed, def)
}
