package server

import (
	"database/sql"
	"encoding/json"
	"testing"

	"lansu/db"
)

func TestDelegationFinishFailureBuffersAndReconciles(t *testing.T) {
	// First verify failure against a closed DB buffers the exact completion payload.
	closedDB, err := sql.Open("pgx", "postgres://127.0.0.1/delegation_recovery_test")
	if err != nil {
		t.Fatal(err)
	}
	if err = closedDB.Close(); err != nil {
		t.Fatal(err)
	}
	broken := &Server{m: &Manager{pg: &db.DB{DB: closedDB}}}
	artifacts := json.RawMessage(`[{"path":"delegations/9/out.txt","size":4,"sha256":"abcd"}]`)
	if err := broken.finishAgentDelegation(9, "completed", "final summary", "", artifacts); err == nil {
		t.Fatal("expected finishAgentDelegation to report DB error against closed connection")
	}
	broken.delegationFinishMu.Lock()
	pending, ok := broken.pendingDelegationFinish[9]
	broken.delegationFinishMu.Unlock()
	if !ok || pending.state != "completed" || pending.result != "final summary" {
		t.Fatalf("expected failed finish to be buffered for reconciliation, got %+v ok=%v", pending, ok)
	}

	// Next verify reconciliation flushes buffered completion once live test PostgreSQL is reachable.
	s, parent, _ := managedTaskFixture(t)
	job, err := s.m.pg.CreateAgentDelegation(t.Context(), parent.ID, parent.ID, "run-reconcile", 1, "review_assistant", "native", "fixture", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.StartAgentDelegation(job.ID); err != nil {
		t.Fatal(err)
	}
	s.delegationFinishMu.Lock()
	s.pendingDelegationFinish = map[int64]pendingDelegationFinish{
		job.ID: {state: "completed", result: "recovered result", reason: "", artifacts: artifacts},
	}
	s.delegationFinishMu.Unlock()

	s.reconcilePendingDelegationFinishes(t.Context())

	s.delegationFinishMu.Lock()
	remaining := len(s.pendingDelegationFinish)
	s.delegationFinishMu.Unlock()
	if remaining != 0 {
		t.Fatalf("expected pending finishes to drain after reconciliation, remaining=%d", remaining)
	}
	stored, err := s.m.pg.AgentDelegation(job.ID)
	if err != nil || stored == nil {
		t.Fatalf("reload delegation failed: %v", err)
	}
	if stored.State != "completed" || stored.Result != "recovered result" {
		t.Fatalf("reconciled delegation state mismatch: %+v", stored)
	}
}
