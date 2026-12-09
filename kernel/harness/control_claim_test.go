package harness

import (
	"context"
	"path/filepath"
	"testing"

	"xbai/llm"
)

func reloadControlQueue(t *testing.T, path string) *ControlQueue {
	t.Helper()
	q := NewControlQueue()
	if err := q.WithStore(NewFileControlStore(path)); err != nil {
		t.Fatalf("reload: %v", err)
	}
	return q
}

func TestControlClaimSurvivesCrashBeforeCheckpoint(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "queue.json")
	q := reloadControlQueue(t, path)
	if _, err := q.FollowUpItemCtx(ctx, ControlItem{ID: "f1", Text: "next", ThinkingLevel: "high"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.SteerItemCtx(ctx, ControlItem{ID: "s1", Text: "pivot"}); err != nil {
		t.Fatal(err)
	}
	dead := ControlOwner{BranchID: "b1", RunID: "run-dead"}
	if got, err := q.ClaimFollowUpCtx(ctx, dead); err != nil || len(got) != 1 || got[0].ID != "f1" {
		t.Fatalf("claim follow-up: %+v %v", got, err)
	}
	if got, err := q.ClaimSteerCtx(ctx, dead); err != nil || len(got) != 1 || got[0].ID != "s1" {
		t.Fatalf("claim steer: %+v %v", got, err)
	}
	if got, _ := q.ClaimFollowUpCtx(ctx, dead); len(got) != 0 {
		t.Fatalf("same run must not re-claim in-flight item: %+v", got)
	}

	// Crash before checkpoint: reload from disk; claims are durable but stale.
	q2 := reloadControlQueue(t, path)
	if s, f := q2.Pending(); s != 1 || f != 1 {
		t.Fatalf("claimed items lost on reload: steer=%d follow=%d", s, f)
	}
	if err := q2.ReconcileClaimsCtx(ctx, func(ControlItem) bool { return false }); err != nil {
		t.Fatal(err)
	}
	next := ControlOwner{BranchID: "b1", RunID: "run-next"}
	got, err := q2.ClaimFollowUpCtx(ctx, next)
	if err != nil || len(got) != 1 || got[0].ID != "f1" || got[0].ThinkingLevel != "high" || got[0].RunID != "run-next" || !got[0].Claimed {
		t.Fatalf("stale claim not re-delivered: %+v %v", got, err)
	}
	if again, _ := q2.ClaimFollowUpCtx(ctx, next); len(again) != 0 {
		t.Fatalf("re-delivered more than once: %+v", again)
	}
	if steer, _ := q2.ClaimSteerCtx(ctx, next); len(steer) != 1 || steer[0].Text != "pivot" {
		t.Fatalf("stale steer not re-delivered: %+v", steer)
	}
}

func TestControlCheckpointBeforeAckIsNotDuplicated(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "queue.json")
	q := reloadControlQueue(t, path)
	for _, id := range []string{"f1", "f2"} {
		if _, err := q.FollowUpItemCtx(ctx, ControlItem{ID: id, Text: id}); err != nil {
			t.Fatal(err)
		}
	}
	if got, err := q.ClaimFollowUpCtx(ctx, ControlOwner{BranchID: "b1", RunID: "run-dead"}, DeliveryOneAtATime); err != nil || len(got) != 1 {
		t.Fatalf("claim: %+v %v", got, err)
	}
	// The transcript checkpoint holding f1 is durable; the process dies before ack.
	checkpointed := map[string]bool{"f1": true}

	q2 := reloadControlQueue(t, path)
	if err := q2.ReconcileClaimsCtx(ctx, func(it ControlItem) bool { return checkpointed[it.ID] }); err != nil {
		t.Fatal(err)
	}
	got, err := q2.ClaimFollowUpCtx(ctx, ControlOwner{BranchID: "b1", RunID: "run-next"})
	if err != nil || len(got) != 1 || got[0].ID != "f2" {
		t.Fatalf("expected only f2 after reconcile, got %+v %v", got, err)
	}
	if err := q2.AckCtx(ctx, "f2"); err != nil {
		t.Fatal(err)
	}
	if err := q2.AckCtx(ctx, "f2", "f1", "missing"); err != nil {
		t.Fatalf("ack must be idempotent: %v", err)
	}
	if _, f := reloadControlQueue(t, path).Pending(); f != 0 {
		t.Fatalf("ack not durable: %d follow-ups left", f)
	}
}

func TestControlClaimHeldByOtherBranchIsNotConsumed(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "queue.json")
	q := reloadControlQueue(t, path)
	if _, err := q.FollowUpItemCtx(ctx, ControlItem{ID: "f1", Text: "a"}); err != nil {
		t.Fatal(err)
	}
	if got, _ := q.ClaimFollowUpCtx(ctx, ControlOwner{BranchID: "b1", RunID: "r1"}); len(got) != 1 {
		t.Fatalf("claim: %+v", got)
	}
	q2 := reloadControlQueue(t, path)
	if got, _ := q2.ClaimFollowUpCtx(ctx, ControlOwner{BranchID: "b2", RunID: "r2"}); len(got) != 0 {
		t.Fatalf("other branch consumed claim: %+v", got)
	}
	if err := q2.ReconcileClaimsCtx(ctx, func(ControlItem) bool { return false }); err != nil {
		t.Fatal(err)
	}
	if got, _ := q2.ClaimFollowUpCtx(ctx, ControlOwner{BranchID: "b1", RunID: "r3"}); len(got) != 1 || got[0].ID != "f1" {
		t.Fatalf("owning branch could not recover claim: %+v", got)
	}
}

func TestRunnerAcksQueuedInputAfterCheckpointAndReconcilesOnRecovery(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "queue.json")
	q := reloadControlQueue(t, path)
	if _, err := q.FollowUpItemCtx(ctx, ControlItem{ID: "goal-1", Text: "goal"}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.ClaimFollowUpCtx(ctx, ControlOwner{RunID: "server"}); err != nil {
		t.Fatal(err)
	}
	// Recovery: the checkpointed transcript already holds the claimed prompt.
	q2 := reloadControlQueue(t, path)
	r := &Runner{Control: q2, SessionID: "b1"}
	r.reconcileControlClaims(ctx, []llm.ChatMessage{{Role: "user", Content: "goal", ControlItemID: "goal-1"}})
	if _, f := q2.Pending(); f != 0 {
		t.Fatalf("checkpointed prompt was not acknowledged: %d left", f)
	}
	if r.controlOwner.BranchID != "b1" || r.controlOwner.RunID == "" {
		t.Fatalf("runner owner not defaulted: %+v", r.controlOwner)
	}
}
