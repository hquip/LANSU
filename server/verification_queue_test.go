package server

import (
	"context"
	"fmt"
	"lansu/db"
	"lansu/intercept"
	"os"
	"testing"
	"xbai/scope"
	"xbai/tool"
)

func TestFindingVerificationReviewCommitsOnlyAfterSuccessfulRun(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	finding, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*finding.TaskID)
	base := verificationExecution(t, s, task.ExplorationID, "staged-base", "Bash", "control")
	proof := verificationExecution(t, s, task.ExplorationID, "staged-proof", "Bash", "proof")
	validation := verificationInput(base, proof)
	for _, status := range []string{"stopped", "completed"} {
		if err := s.submitFindingValidation(ctx, finding.ID, validation); err != nil {
			t.Fatal(err)
		}
		current, _ := s.m.pg.FindingVerification(ctx, finding.ID)
		retest, conversation, created, err := s.m.pg.CreateFindingRetest(ctx, finding.ID, "independent fixture")
		if err != nil || !created {
			t.Fatal(err)
		}
		if started, err := s.m.pg.StartFindingRetest(ctx, retest.ID); err != nil || !started {
			t.Fatal(err)
		}
		s.m.pg.Exec("UPDATE finding_review_queue SET state='running',conversation_id=$2 WHERE finding_id=$1", finding.ID, conversation.ID)
		reviewCtx := intercept.WithConvID(ctx, conversation.ID)
		tools := map[string]tool.Tool{}
		for _, definition := range s.verificationTools() {
			tools[definition.Spec().Name] = definition
		}
		for i := range current.Snapshots {
			if _, err = tools["read_finding_validation_evidence"].Call(reviewCtx, fmt.Sprintf("{\"index\":%d}", i), scope.Scope{}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = tools["record_finding_verification"].Call(reviewCtx, `{"verdict":"confirmed","reason":"verified fixture effect","counter_evidence":"normal control differs"}`, scope.Scope{}); err != nil {
			t.Fatal(err)
		}
		before, _ := s.m.pg.FindingVerification(ctx, finding.ID)
		if before.State != "evidence_ready" {
			t.Fatal("staged decision prematurely confirmed")
		}
		s.finishRetest(retest.ID, status, "fixture terminal state")
		after, _ := s.m.pg.FindingVerification(ctx, finding.ID)
		expected := "inconclusive"
		if status == "completed" {
			expected = "confirmed"
		}
		if after.State != expected {
			t.Fatalf("terminal %s: got %s", status, after.State)
		}
		validation.Version = after.Version
	}
	if _, err := s.m.pg.SetFindingSeverity(finding.ID, db.SeverityCritical); err == nil {
		t.Fatal("confirmed severity edited without renewed verification")
	}
}
