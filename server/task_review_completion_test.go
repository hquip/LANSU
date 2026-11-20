package server

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"lansu/agent"
	"lansu/db"
)

func TestTaskReviewerCannotFinishWithoutSubmittingBoundVerdict(t *testing.T) {
	s, c, row, task, ctx, _ := workflowFixture(t)
	_, frame, _ := s.delegationCaller(ctx)
	job, err := s.m.pg.CreateAgentDelegation(ctx, c.ID, c.ID, frame.RunID, 1, "review_assistant", "native", "Owned local reviewer completion fixture", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.m.pg.StartAgentDelegation(job.ID)
	_, _ = s.m.pg.Exec(`UPDATE agent_task_runs SET review_delegation_id=$2 WHERE task_id=$1`, row.TaskID, job.ID)
	child, _ := s.m.pg.GetConversation(job.ChildConversationID)
	reviewCtx := agent.WithTaskEvidenceReview(s.prepareDelegationContext(s.ctx, child), row.TaskID)
	reviewFrame := reviewCtx.Value(delegationContextKey{}).(*delegationContext)
	hook := &delegationHook{s: s, frame: reviewFrame}
	if _, blocking, _ := hook.Stop(reviewCtx, nil); len(blocking) == 0 {
		t.Fatal("free-form reviewer answer bypassed typed submission")
	}
	if err = s.recordAgentTaskReview(reviewCtx, "blocked", "Owned fixture lacks complete evidence; waiting for local correction", nil); err != nil {
		t.Fatal(err)
	}
	if _, blocking, _ := hook.Stop(reviewCtx, nil); len(blocking) != 0 {
		t.Fatal("submitted blocked verdict could not finish", blocking)
	}
	result, err := s.agentTaskResult(func() *db.AgentTaskRun { r, _ := s.m.pg.AgentTaskRun(row.TaskID); return r }(), true)
	if err != nil || result.IsError {
		t.Fatal(err, result.Output)
	}
	var state struct {
		Phase string `json:"phase"`
	}
	_ = json.Unmarshal([]byte(result.Output), &state)
	if state.Phase == "accepted" {
		t.Fatal("blocked review became accepted")
	}
	if task.lifecycleSnapshot().Status == "done" {
		t.Fatal("review hook altered execution status")
	}
}

func TestTaskReviewFailureReplayDoesNotSilentlyCreateAnotherReviewer(t *testing.T) {
	s, c, row, task, ctx, _ := workflowFixture(t)
	_ = s.m.SetTaskStatus(task.ID, "done")
	_, frame, _ := s.delegationCaller(ctx)
	job, err := s.m.pg.CreateAgentDelegation(ctx, c.ID, c.ID, frame.RunID, 1, "review_assistant", "native", "Owned local incomplete review fixture", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.m.pg.FinishAgentDelegation(job.ID, "failed", "", "No structured review submitted", nil)
	_, _ = s.m.pg.Exec(`UPDATE agent_task_runs SET review_delegation_id=$2 WHERE task_id=$1`, row.TaskID, job.ID)
	replay, err := s.requestAgentTaskReview(ctx, task.ID, "native")
	if err != nil || replay.ID != job.ID {
		t.Fatal("same review request created another model session", err)
	}
	all, _ := s.m.pg.ListAgentDelegations(c.ID)
	if len(all) != 1 {
		t.Fatal("failed review replay created duplicate work", fmt.Sprint(all))
	}
	if err = s.taskReviewDeliveryCheck(context.Background(), job.ChildConversationID); err == nil {
		t.Fatal("missing review verdict was silently accepted")
	}
}
