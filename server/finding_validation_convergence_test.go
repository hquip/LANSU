package server

import (
	"context"
	"strconv"
	"testing"

	"lansu/db"
)

func TestConvergeAfterFindingValidationsIfReady(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	task, err := m.CreateTaskWithOptions("validation-convergence", "discover and validate all findings", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()
	if _, err := m.SetTaskStatusGuardedReason(task.ID, "running", ""); err != nil {
		t.Fatal(err)
	}
	taskID, err := strconv.ParseInt(task.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}

	// 1. No findings yet -> must not converge.
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence when task has 0 findings")
	}

	// Insert two findings for this task.
	var f1, f2 int64
	if err := m.pg.QueryRow(`INSERT INTO findings(task_id, name, severity, verification_state, verification_version) VALUES($1, 'sqli-1', 'high', 'candidate', 1) RETURNING id`, taskID).Scan(&f1); err != nil {
		t.Fatal(err)
	}
	if err := m.pg.QueryRow(`INSERT INTO findings(task_id, name, severity, verification_state, verification_version) VALUES($1, 'xss-2', 'medium', 'candidate', 1) RETURNING id`, taskID).Scan(&f2); err != nil {
		t.Fatal(err)
	}

	// 2. Only 1/2 findings validated -> must not converge, and notifyTaskValidationProgress must not wake.
	if _, err := m.pg.Exec(`INSERT INTO finding_validations(finding_id, version, evidence_version, payload, snapshots, fingerprint) VALUES($1, 1, 0, '{}'::jsonb, '[]'::jsonb, 'fp-1')`, f1); err != nil {
		t.Fatal(err)
	}
	// Drain any existing notification on task.notify.
	select {
	case <-task.notify:
	default:
	}
	s.notifyTaskValidationProgress(context.Background(), taskID)
	select {
	case <-task.notify:
		t.Fatal("expected no notify while findings remain unvalidated")
	default:
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence while 1/2 findings remain unvalidated")
	}

	// 3. Validate second finding (2/2), but an active intent still exists -> must not converge or notify.
	if _, err := m.pg.Exec(`INSERT INTO finding_validations(finding_id, version, evidence_version, payload, snapshots, fingerprint) VALUES($1, 1, 0, '{}'::jsonb, '[]'::jsonb, 'fp-2')`, f2); err != nil {
		t.Fatal(err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"title": "deep-dive-endpoint"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	s.notifyTaskValidationProgress(context.Background(), taskID)
	select {
	case <-task.notify:
		t.Fatal("expected no notify while active intent exists")
	default:
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence while active intent exists")
	}

	// 4. Close the intent, but blocking pending research exists -> must not converge.
	if err := task.Store.SetIntentState(intentID, "done"); err != nil {
		t.Fatal(err)
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{Blocking: 1}) {
		t.Fatal("expected no convergence while blocking research is pending")
	}

	// 5. All intents closed + all 2/2 findings validated -> notifyTaskValidationProgress wakes planner.
	s.notifyTaskValidationProgress(context.Background(), taskID)
	select {
	case <-task.notify:
	default:
		t.Fatal("expected notify when all intents are closed and all findings have validations")
	}

	// 6. Stale validation (verification_version or evidence_version bumped) -> must not notify or converge.
	if _, err := m.pg.Exec(`UPDATE findings SET verification_version = 2 WHERE id = $1`, f2); err != nil {
		t.Fatal(err)
	}
	s.notifyTaskValidationProgress(context.Background(), taskID)
	select {
	case <-task.notify:
		t.Fatal("expected no notify when a finding validation is stale (verification_version bumped)")
	default:
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence when a finding validation is stale (verification_version bumped)")
	}
	if _, err := m.pg.Exec(`UPDATE findings SET verification_version = 1, evidence_version = 2 WHERE id = $1`, f2); err != nil {
		t.Fatal(err)
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence when a finding validation is stale (evidence_version bumped)")
	}
	// Restore current versions on f2.
	if _, err := m.pg.Exec(`UPDATE findings SET verification_version = 1, evidence_version = 0 WHERE id = $1`, f2); err != nil {
		t.Fatal(err)
	}

	// 7. Unmet open goal -> must not auto-close task even when all intents are closed and findings validated.
	goalID, err := task.Store.AddGoal(map[string]any{"text": "produce final report", "vulnclass": ""}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected no convergence while an open goal remains unmet")
	}

	// 8. Mark the open goal as met -> now converges to done.
	if err := task.Store.SetNodeState(goalID, "met"); err != nil {
		t.Fatal(err)
	}
	if !s.engine.convergeAfterFindingValidationsIfReady(context.Background(), task, db.ResearchPendingSummary{}) {
		t.Fatal("expected convergence when all goals are met, all intents are closed, and all findings are validated")
	}
	state := task.lifecycleSnapshot()
	if state.Status != "done" || state.StopReason != db.StopReasonFrontierEmpty {
		t.Fatalf("unexpected task state after convergence: status=%q stop_reason=%q", state.Status, state.StopReason)
	}
}
