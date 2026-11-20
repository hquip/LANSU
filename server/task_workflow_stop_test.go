package server

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lansu/db"
)

func TestWorkflowStopWaitsForExecutorExit(t *testing.T) {
	s, _, row, _, ctx, _ := workflowFixture(t)
	step, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "local-stop-check", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET state='running' WHERE id=$1`, step.ID); err != nil {
		t.Fatal(err)
	}
	runCtx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)
	step.State = "running"
	s.workflowRuns = map[int64]*workflowStepRun{step.ID: {cancel: cancel, step: *step}}
	afterStop, err := s.controlTaskStep(ctx, row.TaskID, step.ID, "cancel", "")
	if err != nil || afterStop.State != "running" || runCtx.Err() == nil || !s.workflowRuns[step.ID].stopping {
		t.Fatalf("stop must signal the run and wait for exit, got %+v, %v", afterStop, err)
	}
	if _, err = s.controlTaskStep(ctx, row.TaskID, step.ID, "retry", "local-retry"); err == nil {
		t.Fatal("retry accepted before the previous run stopped")
	}
	s.finishWorkflowRun(runCtx, step, "completed", nil)
	finished, err := s.m.pg.TaskStep(ctx, step.ID)
	if err != nil || finished.State != "cancelled" || finished.FinishedAt == nil || s.workflowRuns[step.ID] != nil {
		t.Fatalf("stop must settle as cancelled after exit, got %+v, %v", finished, err)
	}
}

func TestWorkflowRunningStopDoesNotWaitForQueueLock(t *testing.T) {
	ctx, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	step := db.TaskStep{ID: 17, TaskID: 41, State: "running"}
	s := &Server{workflowRuns: map[int64]*workflowStepRun{step.ID: {cancel: cancel, step: step}}}
	if s.stopRunningWorkflowStep(99, step.ID) != nil || ctx.Err() != nil {
		t.Fatal("stop crossed the task boundary")
	}
	result := make(chan error, 1)
	s.workflowMu.Lock()
	go func() {
		current, err := s.controlTaskStep(ctx, step.TaskID, step.ID, "cancel", "")
		if err == nil && (current == nil || current.State != "running") {
			err = fmt.Errorf("stop confirmed termination before exit")
		}
		result <- err
	}()
	select {
	case err := <-result:
		s.workflowMu.Unlock()
		if err != nil || ctx.Err() == nil {
			t.Fatalf("active run was not signalled: %v", err)
		}
	case <-time.After(time.Second):
		s.workflowMu.Unlock()
		t.Fatal("stop request waited for the queue lock")
	}
}

func TestWorkflowWriteFailureStopsDispatch(t *testing.T) {
	sqlDB, err := sql.Open("pgx", "postgres://127.0.0.1/workflow_test")
	if err != nil {
		t.Fatal(err)
	}
	if err = sqlDB.Close(); err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancelCause(t.Context())
	defer cancel(nil)
	s := &Server{
		m:            &Manager{pg: &db.DB{DB: sqlDB}},
		workflowRuns: map[int64]*workflowStepRun{1: {cancel: cancel}},
	}
	s.finishWorkflowRun(t.Context(), &db.TaskStep{ID: 1, TaskID: 42}, "completed", nil)
	fault := s.workflowBlocked.Load()
	if fault == nil || fault.TaskID != 42 || fault.StepID != 1 || fault.At.IsZero() || s.workflowRuns[1] != nil {
		t.Fatal("failed completion must pause the queue and retire the in-memory run")
	}
}

func TestWorkflowQueueFaultRecoversAfterDatabaseReturns(t *testing.T) {
	s, _, row, _, ctx, _ := workflowFixture(t)
	step, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "fault-recovery", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	s.blockWorkflowQueue("fixture fault", row.TaskID, step.ID)
	if !s.tryRecoverWorkflowQueue(ctx) {
		t.Fatal("completed fixture state should clear the queue fault")
	}
	if s.workflowBlocked.Load() != nil {
		t.Fatal("queue fault remained after recovery")
	}
}

func TestWorkflowStatusAndSummaryDownloadDoNotWriteFiles(t *testing.T) {
	s, _, row, task, ctx, _ := workflowFixture(t)
	step, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "local-readonly-check", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET state='running', started_at=now(), conversation_id=$2 WHERE id=$1`, step.ID, row.ConversationID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.AppendConvActivity(row.ConversationID, db.Activity{Kind: "text", Summary: "Local fixture response"}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(s.m.dir, "tasks", task.ID, "deliverables", "task-summary.md")
	view, err := s.taskWorkflowStatusView(ctx, row, task)
	if err != nil || view["summary_available"] != true {
		t.Fatalf("status did not advertise summary download: %v", err)
	}
	timing := view["steps"].([]map[string]any)[0]["timing"].(map[string]any)
	if timing["first_response_ms"] == nil {
		t.Fatal("batched timing did not include the fixture response")
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("reading status must leave the workspace unchanged, stat error %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.SetPathValue("id", task.ID)
	req.SetPathValue("action", "summary")
	res := httptest.NewRecorder()
	s.taskWorkflowAPI(res, req)
	if res.Code != 200 || !strings.Contains(res.Body.String(), "# 任务 #"+task.ID+" 总结") {
		t.Fatalf("could not render download: status %d, body %s", res.Code, res.Body.String())
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("downloading summary must leave the workspace unchanged, stat error %v", err)
	}
}

func TestWorkflowRecordingRetentionOnlyPrunesExpiredDebugRows(t *testing.T) {
	s, _, _, _, ctx, _ := workflowFixture(t)
	const insert = `INSERT INTO llm_records(ts, request_body) VALUES ($1,'local fixture') RETURNING id`
	now := time.Now().UTC()
	var expired, recent int64
	if err := s.m.pg.QueryRowContext(ctx, insert, now.Add(-48*time.Hour)).Scan(&expired); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.QueryRowContext(ctx, insert, now).Scan(&recent); err != nil {
		t.Fatal(err)
	}
	const usage = `INSERT INTO llm_usage(ts,model,input_tokens) VALUES ($1,'retention-fixture',1) RETURNING id`
	var counter int64
	if err := s.m.pg.QueryRowContext(ctx, usage, now.Add(-48*time.Hour)).Scan(&counter); err != nil {
		t.Fatal(err)
	}
	defer s.m.pg.Exec(`DELETE FROM llm_usage WHERE id=$1`, counter)
	defer s.m.pg.Exec(`DELETE FROM llm_records WHERE id IN ($1,$2)`, expired, recent)
	s.pruneExpiredLLMRecords(1)
	var haveExpired, haveRecent, haveUsage bool
	if err := s.m.pg.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM llm_records WHERE id=$1),
		EXISTS(SELECT 1 FROM llm_records WHERE id=$2),
		EXISTS(SELECT 1 FROM llm_usage WHERE id=$3)`, expired, recent, counter).Scan(&haveExpired, &haveRecent, &haveUsage); err != nil {
		t.Fatal(err)
	}
	if haveExpired || !haveRecent || !haveUsage {
		t.Fatalf("expired=%v recent=%v usage=%v", haveExpired, haveRecent, haveUsage)
	}
}
