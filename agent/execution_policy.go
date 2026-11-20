package agent

import (
	"strings"

	actool "xbai/tool"
)

// Auto operates the platform through typed control tools. Neither database
// bindings nor a resumed transcript may give it a host shell or target tools.
var autoControlTools = map[string]bool{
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

func enforceAgentRole(key string, tools []actool.Tool, def DeferredInfo) ([]actool.Tool, DeferredInfo) {
	if key == "claude_sdk" {
		allowed := make([]actool.Tool, 0, len(tools))
		names := make(map[string]bool)
		for _, t := range tools {
			name := t.Spec().Name
			if name == "Bash" || name == "WebFetch" || strings.HasPrefix(strings.ToLower(name), "shell_") {
				continue
			}
			allowed = append(allowed, t)
			names[name] = true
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
		return allowed, def
	}
	if key != "auto" {
		return tools, def
	}
	allowed := make([]actool.Tool, 0, len(tools))
	names := make(map[string]bool)
	for _, t := range tools {
		if autoControlTools[t.Spec().Name] {
			allowed = append(allowed, t)
			names[t.Spec().Name] = true
		}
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
	return allowed, def
}

const isolatedExecutionNotice = `

【本地执行边界】文件工具仅可访问当前任务或会话目录。Bash 仅在平台已配置并验证的隔离环境中执行；未配置隔离环境时不提供宿主机 Shell，不能改用交互 Shell、脚本工作流或其他工具读取平台源码、配置、密钥或数据库。技能参考文档用 Skill(name=技能名, reference=技能内相对路径) 读取，不用通用文件工具访问平台技能目录。环境缺失应如实报告阻塞并交给用户处理，禁止自行搜索平台内部目录寻找配置或修复运行环境。`
