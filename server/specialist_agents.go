package server

import (
	"encoding/json"

	"lansu/agent"
)

func (s *Server) seedSpecialistBindings() error {
	if err := s.seedAnalysisSpecialistBindings(); err != nil {
		return err
	}
	if err := s.seedAttackSpecialistBindings(); err != nil {
		return err
	}
	if err := s.seedSourceLeakBindings(); err != nil {
		return err
	}
	if err := s.seedCloudProbeBindings(); err != nil {
		return err
	}
	if err := s.seedControlPlaneAuditBindings(); err != nil {
		return err
	}
	if err := s.seedCloudCredentialBindings(); err != nil {
		return err
	}
	if err := s.seedWXPackageBindings(); err != nil {
		return err
	}
	if err := s.seedDiscoverAssetsBindings(); err != nil {
		return err
	}
	return s.seedLogicSpecialistWiring()
}

// seedDiscoverAssetsBindings ensures the native pure-Go discover_assets tool is
// bound to all orchestration, planning, and execution roles on upgraded DBs.
func (s *Server) seedDiscoverAssetsBindings() error {
	const flag = "discover_assets_tool_binding_v1"
	if s.m.pg.GetBool(flag, false) {
		return nil
	}
	for _, key := range []string{"worker", "pentest", "planner", "mainagent", "auto", "auth_logic_tester", "injection_tester", "client_xss_tester"} {
		if err := s.m.pg.AddAgentToToolBinding(key, []string{"discover_assets"}); err != nil {
			return err
		}
	}
	return s.m.pg.SetBool(flag, true)
}

// seedLogicSpecialistWiring connects the attack specialists (especially
// auth_logic_tester) to the task research ledger, online reflexion board, and
// Phase 2 knowledge base, and non-destructively upgrades unmodified legacy
// auth_logic_tester default prompts.
func (s *Server) seedLogicSpecialistWiring() error {
	const flag = "logic_specialist_wiring_v1"
	if !s.m.pg.GetBool(flag, false) {
		logicTools := []string{
			"research_get_overview",
			"research_get_item",
			"research_save_feature",
			"research_save_case",
			"research_save_chain",
			"record_reflection",
			"kb_search",
			"kb_get",
			"kb_mark_used",
		}
		if err := s.m.pg.AddAgentToToolBinding("auth_logic_tester", logicTools); err != nil {
			return err
		}
		sharedTools := []string{"record_reflection", "kb_search", "kb_get", "kb_mark_used"}
		for _, key := range []string{"injection_tester", "client_xss_tester"} {
			if err := s.m.pg.AddAgentToToolBinding(key, sharedTools); err != nil {
				return err
			}
		}
		if row, err := s.m.pg.GetAgentByKey("auth_logic_tester"); err != nil {
			return err
		} else if row != nil {
			tmpl := agent.BuiltinPromptSeeds()["auth_logic_tester"]
			if tmpl != "" {
				if cur, cerr := s.m.pg.CurrentPrompt(row.ID); cerr == nil && (cur == "" || cur == agent.AuthLogicTesterLegacyPrompt) {
					if _, uerr := s.m.pg.ResetPromptToDefault(row.ID, tmpl); uerr != nil {
						return uerr
					}
				}
			}
		}
		if err := s.m.pg.SetBool(flag, true); err != nil {
			return err
		}
	}
	const flagV2 = "logic_specialist_authdiff_wiring_v2"
	if !s.m.pg.GetBool(flagV2, false) {
		if err := s.m.pg.AddAgentToToolBinding("auth_logic_tester", []string{"auth_diff_readonly", "list_api_inventory"}); err != nil {
			return err
		}
		if err := s.m.pg.SetBool(flagV2, true); err != nil {
			return err
		}
	}
	const flagV3 = "adaptive_and_reverse_tools_v1"
	if !s.m.pg.GetBool(flagV3, false) {
		adaptiveTools := []string{
			"read_nodes", "orchestration_state",
			"publish_capability", "invalidate_capability",
			"record_assertion", "correct_fact",
			"start_reverse_proxy", "list_reverse_proxies", "stop_reverse_proxy",
		}
		for _, key := range []string{"auth_logic_tester", "injection_tester", "client_xss_tester"} {
			if err := s.m.pg.AddAgentToToolBinding(key, adaptiveTools); err != nil {
				return err
			}
		}
		if err := s.m.pg.SetBool(flagV3, true); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) seedWXPackageBindings() error {
	readTool, err := s.m.pg.GetTool("wxapkg_read")
	if err != nil {
		return err
	}
	if readTool != nil && readTool.System {
		offset, err := json.Marshal(wxPackageOffsetParam)
		if err != nil {
			return err
		}
		if err := s.m.pg.EnsureToolParameter("wxapkg_read", "offset", offset); err != nil {
			return err
		}
	}
	const flag = "wxapkg_offline_tools_v1"
	if s.m.pg.GetBool(flag, false) {
		return nil
	}
	for _, key := range []string{"js_analyst", "component_analyst"} {
		if err := s.m.pg.AddAgentToToolBinding(key, []string{"wxapkg_unpack", "wxapkg_read"}); err != nil {
			return err
		}
	}
	return s.m.pg.SetBool(flag, true)
}

func (s *Server) seedCloudProbeBindings() error {
	const key = "cloud_probe_tools_v1"
	if s.m.pg.GetBool(key, false) {
		return nil
	}
	if err := s.m.pg.AddAgentToToolBinding("auth_logic_tester", []string{"analyze_storage_bucket"}); err != nil {
		return err
	}
	return s.m.pg.SetBool(key, true)
}

func (s *Server) seedControlPlaneAuditBindings() error {
	const flag = "controlplane_audit_tools_v1"
	if s.m.pg.GetBool(flag, false) {
		return nil
	}
	if err := s.m.pg.AddAgentToToolBinding("auth_logic_tester", []string{"analyze_controlplane_exposure"}); err != nil {
		return err
	}
	return s.m.pg.SetBool(flag, true)
}

func (s *Server) seedCloudCredentialBindings() error {
	const flag = "cloud_credential_tools_v1"
	if s.m.pg.GetBool(flag, false) {
		return nil
	}
	if err := s.m.pg.AddAgentToToolBinding("auth_logic_tester", []string{"analyze_cloud_credentials"}); err != nil {
		return err
	}
	return s.m.pg.SetBool(flag, true)
}

func (s *Server) seedSourceLeakBindings() error {
	const flag = "source_leak_tools_v1"
	if s.m.pg.GetBool(flag, false) {
		return nil
	}
	if err := s.m.pg.AddAgentToToolBinding("auth_logic_tester", []string{"audit_source_leak"}); err != nil {
		return err
	}
	return s.m.pg.SetBool(flag, true)
}

func (s *Server) seedAnalysisSpecialistBindings() error {
	if s.m.pg.GetBool("top_level_analysis_agents_v1", false) {
		return nil
	}
	tools := []string{"record_fact", "get_investigation_progress", "save_investigation_progress", "traffic_search", "traffic_get", "traffic_blob", "get_task_graph", "get_task_node_detail", "get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces", "list_task_findings", "research_get_overview", "research_get_item", "research_save_feature", "research_save_case"}
	for _, key := range []string{"js_analyst", "component_analyst"} {
		if err := s.m.pg.SetAgentDelegatable(key, true); err != nil {
			return err
		}
		if err := s.m.pg.AddAgentToToolBinding(key, tools); err != nil {
			return err
		}
		row, err := s.m.pg.GetAgentByKey(key)
		if err != nil {
			return err
		}
		if row != nil {
			if err := s.m.pg.SeedPromptIfEmpty(row.ID, agent.BuiltinPromptSeeds()[key]); err != nil {
				return err
			}
		}
	}
	return s.m.pg.SetBool("top_level_analysis_agents_v1", true)
}

// seedAttackSpecialistBindings bootstraps the three minimal-privilege attack
// specialists (item #8). Gated by its own flag so it also runs on DBs that
// already set the analysis-agents flag. Each role gets the pentest-equivalent
// evidence/traffic tool set; auth_logic_tester additionally gets the identity
// tools needed for multi-account authorization matrices. Domain skills and
// apitest tools are wired separately (builtinSkillVisibility + apitest_runtime).
func (s *Server) seedAttackSpecialistBindings() error {
	if !s.m.pg.GetBool("attack_specialist_agents_v1", false) {
		base := []string{"record_fact", "get_investigation_progress", "save_investigation_progress", "traffic_search", "traffic_get", "traffic_blob"}
		extra := map[string][]string{
			"auth_logic_tester": {"auth_wait_for_human", "auth_list_identities", "auth_login_identity", "auth_verify_identity", "auth_request", "auth_browser"},
		}
		for _, key := range []string{"auth_logic_tester", "injection_tester", "client_xss_tester"} {
			if err := s.m.pg.SetAgentDelegatable(key, true); err != nil {
				return err
			}
			tools := append(append([]string{}, base...), extra[key]...)
			if err := s.m.pg.AddAgentToToolBinding(key, tools); err != nil {
				return err
			}
			row, err := s.m.pg.GetAgentByKey(key)
			if err != nil {
				return err
			}
			if row != nil {
				if err := s.m.pg.SeedPromptIfEmpty(row.ID, agent.BuiltinPromptSeeds()[key]); err != nil {
					return err
				}
			}
		}
		if err := s.m.pg.SetBool("attack_specialist_agents_v1", true); err != nil {
			return err
		}
	}
	if !s.m.pg.GetBool("attack_specialist_agents_v2_core_tools", false) {
		coreTools := []string{
			"report_finding", "submit_finding_validation", "get_finding_validation",
			"insert_assets", "list_assets", "list_findings",
			"capture_status", "node_detail", "active_discovery",
			"fingerprint_assets", "world_model_summary", "list_api_inventory",
		}
		for _, key := range []string{"auth_logic_tester", "injection_tester", "client_xss_tester"} {
			if err := s.m.pg.AddAgentToToolBinding(key, coreTools); err != nil {
				return err
			}
		}
		return s.m.pg.SetBool("attack_specialist_agents_v2_core_tools", true)
	}
	return nil
}
