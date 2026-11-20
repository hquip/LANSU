package server

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	actool "xbai/tool"
)

func TestWorkflowReviewDraftCorrectionAndExplicitNewRound(t *testing.T) {
	s, c, row, task, ctx, _ := workflowFixture(t)
	_, frame, err := s.delegationCaller(ctx)
	if err != nil {
		t.Fatal(err)
	}
	goal, err := task.Store.AddGoal(map[string]any{"text": "Read owned saved proof"}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.SetNodeState(goal, "met")
	_, _ = s.m.pg.Exec(`UPDATE agent_task_runs SET capture_required=false WHERE task_id=$1`, row.TaskID)
	if err = s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	s.engine.emitActivity(task, db.Activity{Kind: "tool_result", Tool: "owned_fixture", Summary: "Owned proof", Detail: "Owned proof"})
	var evidenceID int64
	_ = s.m.pg.QueryRow(`SELECT max(id) FROM activity WHERE exploration_id=$1 AND kind='tool_result' AND NOT is_error`, task.ExpID).Scan(&evidenceID)
	job, err := s.m.pg.CreateAgentDelegation(ctx, c.ID, c.ID, frame.RunID, 1, "review_assistant", "native", "Owned review revision fixture", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.m.pg.StartAgentDelegation(job.ID)
	_, _ = s.m.pg.Exec(`UPDATE agent_task_runs SET review_delegation_id=$2 WHERE task_id=$1`, row.TaskID, job.ID)
	child, _ := s.m.pg.GetConversation(job.ChildConversationID)
	review := agent.WithTaskEvidenceReview(s.prepareDelegationContext(ctx, child), row.TaskID)
	if err = s.recordAgentTaskReview(review, "blocked", "Draft fixture review", []int64{evidenceID}); err != nil {
		t.Fatal(err)
	}
	if err = s.recordAgentTaskReview(review, "accepted", "Actual proof checked", []int64{evidenceID}); err != nil {
		t.Fatal("draft correction rejected", err)
	}
	current, _ := s.m.pg.AgentTaskRun(row.TaskID)
	result, err := s.agentTaskResult(current, true)
	if err != nil || result.IsError {
		t.Fatal(err, result.Output)
	}
	var status struct {
		Phase string `json:"phase"`
	}
	_ = json.Unmarshal([]byte(result.Output), &status)
	if status.Phase == "accepted" {
		t.Fatal("running reviewer published an effective acceptance")
	}
	_ = s.m.pg.FinishAgentDelegation(job.ID, "completed", "Owned review complete", "", json.RawMessage(`[]`))
	if err = s.recordAgentTaskReview(review, "blocked", "Late overwrite", []int64{evidenceID}); err == nil {
		t.Fatal("sealed review overwritten")
	}
	_, _ = s.m.pg.Exec(`UPDATE agent_task_runs SET review_verdict='incomplete' WHERE task_id=$1`, row.TaskID)
	provider := &taskReviewFixtureProvider{evidence: evidenceID, verdict: "accepted"}
	oldAugment, oldResolve := agent.ToolAugment, agent.ToolResolve
	t.Cleanup(func() { agent.ToolAugment, agent.ToolResolve = oldAugment, oldResolve })
	agent.ToolAugment = func(context.Context, string) ([]actool.Tool, agent.DeferredInfo, func()) {
		tools, _ := s.hostTools()
		return tools, agent.DeferredInfo{}, func() {}
	}
	agent.ToolResolve = nil
	setRetestProvider(s, retestProvider{complete: provider.Complete})
	second, err := s.requestAgentTaskReview(ctx, task.ID, "native", true)
	if err != nil || second.ID == job.ID {
		t.Fatal("new readonly review not created", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		stored, _ := s.m.pg.AgentDelegation(second.ID)
		if stored.State == "completed" {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	again, err := s.requestAgentTaskReview(ctx, task.ID, "native", true)
	if err != nil || again.ID != second.ID {
		t.Fatal("successful review duplicated", err)
	}
	if task.lifecycleSnapshot().Status != "done" {
		t.Fatal("new review resumed the original execution")
	}
}
