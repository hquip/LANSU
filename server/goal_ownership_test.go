package server

import (
	"context"
	"encoding/json"
	"testing"

	"lansu/db"
	"xbai/llm"
)

func TestWorkflowGoalOwnershipPreventsAcceptedCycleAndPreservesLegacy(t *testing.T) {
	s, _, row, task, _, _ := workflowFixture(t)
	for _, goal := range []map[string]any{
		{"text": "独立验收助手核验全部原验收条件通过，任务 phase 最终为 accepted"},
		{"text": "request_agent_task_review 通过以后结束当前执行任务"},
		{"text": "不得读取平台代码，最后由独立验收助手让任务 phase=accepted"},
		{"text": "生成由Auto调度的报告", "owner": "controller"},
		{"text": "report 步骤使用已有 evidence.png 生成 DOCX 并通过 update_finding_report 保存"},
	} {
		if _, err := task.Store.AddGoal(goal, "fixture"); err == nil {
			t.Fatal("controller completion became an executor prerequisite")
		}
	}
	for _, text := range []string{"读取当前任务JS和组件分析的真实产物", "核验业务订单的 accepted 状态", "单元测试代码中的 phase=accepted 分支"} {
		if _, err := task.Store.AddGoal(map[string]any{"text": text, "owner": "executor"}, "fixture"); err != nil {
			t.Fatal("legitimate execution goal rejected", err)
		}
	}
	if _, err := s.m.pg.Exec(`UPDATE agent_task_runs SET workflow_enabled=false WHERE task_id=$1`, row.TaskID); err != nil {
		t.Fatal(err)
	}
	if _, err := task.Store.AddGoal(map[string]any{"text": "独立任务验收后 phase=accepted"}, "fixture"); err != nil {
		t.Fatal("legacy task behavior changed", err)
	}
}

func TestWorkflowGoalFallbackUsesExecutionCriteria(t *testing.T) {
	s, _, row, task, ctx, _ := workflowFixture(t)
	setRetestProvider(s, retestProvider{complete: func(_ context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("No generated objectives")}), "end_turn", llm.TokenUsage{}, nil
	}})
	criteria := []string{"保存JS和组件的实际分析产物", "独立验收助手通过，任务 phase=accepted", "report 步骤产出真实DOCX"}
	data, _ := json.Marshal(criteria)
	if _, err := s.m.pg.Exec(`UPDATE agent_task_runs SET acceptance=$2 WHERE task_id=$1`, row.TaskID, string(data)); err != nil {
		t.Fatal(err)
	}
	task.Goal = "任务最终 phase=accepted"
	goals := s.createGoals(ctx, task, nil)
	if len(goals) != 1 || goals[0].Text != criteria[0] {
		t.Fatalf("fallback created a circular objective: %+v", goals)
	}
	nodes, err := task.Store.ListByKind(db.KindGoal, 100)
	if err != nil || len(nodes) != 1 {
		t.Fatal("unexpected persisted objectives", err)
	}
}

func TestManagedTaskRejectsControllerOnlyAcceptance(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	before := len(s.m.List())
	_, err := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "controller-only-contract", Description: "Owned scope fixture", Goal: "读取已有产物并保留实际证据", Scope: "Only owned saved material", ExecutionAgent: "pentest", Acceptance: []string{"独立任务验收后 phase=accepted"}})
	if err == nil {
		t.Fatal("circular controller-only acceptance was admitted")
	}
	if len(s.m.List()) != before {
		t.Fatal("invalid acceptance created a task")
	}
}
