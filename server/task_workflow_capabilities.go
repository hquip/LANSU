package server

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"path/filepath"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/skill"
)

var workflowRoleTools = map[string][]string{
	"auth_logic_tester": {},
	"injection_tester":  {},
	"client_xss_tester": {},
	"pentest":           {"request_task_analysis", "request_task_step", "get_task_analysis_result", "get_requested_task_step"},
	"asset_mapper":      {}, "js_analyst": {"inspect_js_material"}, "component_analyst": {},
	"retester": {"get_finding_retest_context", "record_finding_retest_result", "get_finding_validation", "submit_finding_validation", "read_finding_validation_evidence", "record_finding_verification"},
	"reporter": {"get_finding_traffic", "update_finding_report", "export_finding_docx"}, "review_assistant": {"record_agent_task_review", "get_agent_task_review_context"},
}

type workflowProbe struct {
	State      string    `json:"state"`
	Reason     string    `json:"reason,omitempty"`
	CheckedAt  time.Time `json:"checked_at"`
	DurationMS int64     `json:"duration_ms"`
	ToolCount  int       `json:"tool_count,omitempty"`
}

func workflowProbeKey(kind string, value any) string {
	b, _ := json.Marshal(value)
	return fmt.Sprintf("workflow.probe.%s.%x", kind, sha256.Sum256(b))
}

func (s *Server) workflowModel(role string) (agent.Config, bool) {
	if id := s.effectiveProfileForAgent(role, nil); id != nil {
		p, err := s.m.pg.ProfileByID(*id)
		if err != nil {
			return agent.Config{}, false
		}
		return s.profileConfig(p)
	}
	return s.loadLLMConfig()
}

func (s *Server) cachedWorkflowProbe(key string) workflowProbe {
	var probe workflowProbe
	raw, ok, err := s.m.pg.GetSetting(key)
	if err != nil || !ok || json.Unmarshal([]byte(raw), &probe) != nil {
		return workflowProbe{State: "unverified"}
	}
	if time.Since(probe.CheckedAt) > 10*time.Minute || probe.State == "checking" && time.Since(probe.CheckedAt) > 2*time.Minute {
		probe.State = "unverified"
	}
	return probe
}

func workflowMCPKey(m *db.MCPServer) string {
	return workflowProbeKey("mcp", []any{m.ID, m.Transport, m.Command, string(m.Args), string(m.Env), m.URL, m.Enabled, m.Insecure})
}

func (s *Server) taskWorkflowCapabilities() []map[string]any {
	reg, regErr := skill.Load(s.skillDir)
	servers, serversErr := s.m.pg.ListMCP()
	result := []map[string]any{}
	for _, key := range []string{"pentest", "auth_logic_tester", "injection_tester", "client_xss_tester", "asset_mapper", "js_analyst", "component_analyst", "retester", "reporter", "review_assistant"} {
		actor, err := s.m.pg.GetAgentByKey(key)
		enabled := err == nil && actor != nil && actor.Enabled
		missing := []string{}
		for _, name := range workflowRoleTools[key] {
			t, e := s.m.pg.GetTool(name)
			if e != nil || t == nil || !t.Enabled || !contains(t.Agents, key) {
				missing = append(missing, name)
			}
		}
		executor := "native"
		missingSkills := []string{}
		mcps := []map[string]any{}
		runtimeReady := false
		if actor != nil {
			if actor.Executor != "" {
				executor = actor.Executor
			}
			if executor == "claude_sdk" {
				runtimeReady = s.validateClaudeSDKRuntime() == nil
			} else {
				_, e := s.loadAgentRuntime()
				runtimeReady = e == nil
			}
			names, e := s.m.pg.AgentSkillNames(actor.ID)
			gated := map[string]bool{}
			for _, name := range names {
				if regErr != nil || reg == nil || !filepath.IsLocal(name) || len(reg.SelectDirectories([]string{name}).All()) == 0 {
					missingSkills = append(missingSkills, name)
					continue
				}
				for _, entry := range reg.SelectDirectories([]string{name}).All() {
					for _, server := range skill.MCPNames(entry) {
						gated[server] = true
					}
				}
			}
			if e != nil {
				missingSkills = append(missingSkills, "技能配置读取失败")
			}
			for role, required := range map[string]string{"js_analyst": "js-analysis", "component_analyst": "component-analysis", "auth_logic_tester": "api-recon", "injection_tester": "sql-injection", "client_xss_tester": "browser-validation"} {
				if key == role && !contains(names, required) {
					missingSkills = append(missingSkills, required+"（未绑定）")
				}
			}
			ids, _ := s.m.pg.AgentVisible(actor.ID, "mcp")
			// Offline materials/report/review modes do not require target MCPs.
			if key == "pentest" || key == "retester" || key == "auth_logic_tester" || key == "injection_tester" || key == "client_xss_tester" {
				for _, m := range servers {
					if workflowContainsID(ids, m.ID) || gated[m.Name] {
						mcps = append(mcps, map[string]any{"id": m.ID, "name": m.Name, "enabled": m.Enabled, "probe": s.cachedWorkflowProbe(workflowMCPKey(m))})
					}
				}
			}
		}
		cfg, configured := s.workflowModel(key)
		modelProbe := workflowProbe{State: "unconfigured"}
		if configured {
			modelProbe = s.cachedWorkflowProbe(workflowProbeKey("model", cfg))
		}
		ready := enabled && len(missing) == 0 && len(missingSkills) == 0 && configured && runtimeReady && serversErr == nil
		result = append(result, map[string]any{"agent_key": key, "enabled": enabled, "executor": executor, "required_tools_ready": len(missing) == 0, "missing_tools": missing, "missing_skills": missingSkills, "model_configured": configured, "model_probe": modelProbe, "runtime_ready": runtimeReady, "runtime_probe": workflowProbe{State: "unverified"}, "configuration_ready": ready, "mcps": mcps, "mcp_config_readable": serversErr == nil})
	}
	return result
}

func workflowContainsID(values []int64, id int64) bool {
	for _, v := range values {
		if v == id {
			return true
		}
	}
	return false
}
