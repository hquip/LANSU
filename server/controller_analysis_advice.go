package server

import (
	"context"
	"errors"
	"lansu/db"
	"lansu/traffic"
	"strconv"
)

func (s *Server) analysisExecutorOrigin(row *db.AgentTaskRun, task *Task, explicit *int64) (executorAnalysisOrigin, error) {
	if !row.ExecutorAnalysisEnabled || (row.ExecutionAgent != "worker" && row.ExecutionAgent != "pentest") {
		if explicit != nil {
			return executorAnalysisOrigin{}, errors.New("此任务未启用执行者分析协作")
		}
		return executorAnalysisOrigin{}, nil
	}
	state := task.lifecycleSnapshot()
	if state.Paused || state.Queued || isTerminalStatus(state.Status) || s.engine.IsPaused(task.ID) {
		if explicit != nil {
			return executorAnalysisOrigin{}, errors.New("执行任务未处于运行状态")
		}
		return executorAnalysisOrigin{}, nil
	}
	s.engine.workMu.Lock()
	ids := []int64{}
	for id := range s.engine.work {
		ids = append(ids, id)
	}
	s.engine.workMu.Unlock()
	candidates := []int64{}
	for _, id := range ids {
		if explicit != nil && id != *explicit {
			continue
		}
		node, e := task.Store.GetNode(id)
		if e != nil {
			return executorAnalysisOrigin{}, e
		}
		if node != nil && node.Kind == db.KindIntent && node.State == "running" {
			candidates = append(candidates, id)
		}
	}
	if len(candidates) == 1 {
		return executorAnalysisOrigin{IntentID: candidates[0], AgentKey: row.ExecutionAgent}, nil
	}
	if explicit != nil {
		return executorAnalysisOrigin{}, errors.New("executor_intent_id不属于当前运行的本任务意图")
	}
	return executorAnalysisOrigin{}, nil
}

func (s *Server) taskAnalysisAdvice(row *db.AgentTaskRun, materials []traffic.TaskMaterialRef, records []db.ResearchItem, jobs []db.AgentDelegation, executor bool) []map[string]any {
	result := []map[string]any{}
	if row == nil || !row.ExecutorAnalysisEnabled || (row.ExecutionAgent != "worker" && row.ExecutionAgent != "pentest") {
		return result
	}
	for _, role := range []string{"js_analyst", "component_analyst"} {
		entry := "delegate_task_analysis"
		if executor {
			entry = "request_task_analysis"
		}
		state := "needs_material"
		ids := []int64{}
		for _, job := range jobs {
			if job.AnalysisTaskID == nil || *job.AnalysisTaskID != row.TaskID || job.AgentKey != role {
				continue
			}
			ids = append(ids, job.ID)
			if job.State == "queued" || job.State == "running" {
				state = "active"
			} else if !job.Delivered && state != "active" {
				state = "collect_first"
			} else if state == "needs_material" {
				state = "review_existing"
			}
		}
		trafficIDs := []string{}
		recordIDs := []int64{}
		for _, material := range materials {
			eligible := material.HandoffEligible
			if role == "js_analyst" {
				eligible = material.JSAnalysisEligible
			}
			if eligible && len(trafficIDs) < 8 {
				trafficIDs = append(trafficIDs, material.TrafficID)
			}
		}
		for _, record := range records {
			if role == "component_analyst" && record.Kind == "feature" && len(recordIDs) < 12 {
				recordIDs = append(recordIDs, record.ID)
			}
		}
		if state == "needs_material" && len(trafficIDs)+len(recordIDs) > 0 {
			state = "available"
		}
		actor, e := s.m.pg.GetAgentByKey(role)
		if e != nil || actor == nil || !actor.Enabled {
			state = "disabled"
		}
		result = append(result, map[string]any{"agent_key": role, "state": state, "entry_tool": entry, "traffic_ids": trafficIDs, "record_ids": recordIDs, "existing_delegation_ids": ids, "dispatch_rule": "先收取已有交付。材料存在时明确判断该角色的分析缺口；独立功能/组件链需组件分析，脚本接口/数据流缺口需JS分析；不空派、不重复已有工作。"})
	}
	return result
}

func (s *Server) controllerAnalysisActions(ctx context.Context, snapshot controllerUpdateSnapshot) []map[string]any {
	actions := []map[string]any{}
	for _, signal := range snapshot.Tasks {
		if signal.Paused || isTerminalStatus(signal.Status) {
			continue
		}
		id, e := strconv.ParseInt(signal.TaskID, 10, 64)
		if e != nil {
			continue
		}
		row, e := s.m.pg.AgentTaskRun(id)
		if e != nil || row == nil || !row.ExecutorAnalysisEnabled {
			continue
		}
		index, e := s.controllerTaskMaterials(ctx, row, 0, 8)
		if e != nil {
			continue
		}
		advice, _ := index["analysis_advice"].([]map[string]any)
		for _, item := range advice {
			if item["state"] != "available" {
				continue
			}
			args := map[string]any{"task_id": signal.TaskID, "agent_key": item["agent_key"], "traffic_ids": item["traffic_ids"], "record_ids": item["record_ids"], "instruction": "依据当前任务目标分析这些已保存材料，交付有来源的功能/组件消费者链或脚本数据流、条件假设、未知及验证工作包；不新增目标请求。"}
			actions = append(actions, map[string]any{"tool": "delegate_task_analysis", "arguments": args, "reason": "当前存在可交接材料而该角色尚无相关分析；按实际缺口判断后分派，已有工作不重复。"})
		}
	}
	return actions
}
