package server

import "lansu/agent"

func (s *Server) seedSpecialistBindings() error {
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
