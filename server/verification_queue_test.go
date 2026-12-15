package server

import (
	"context"
	"fmt"
	"lansu/db"
	"lansu/intercept"
	"os"
	"testing"
	"time"
	"xbai/llm"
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

func TestIsTransientVerificationFailure(t *testing.T) {
	for _, message := range []string{
		"model HTTP 503: Service temporarily unavailable",
		"model HTTP 429: rate limited",
		"llm stream idle timeout (4m0s without data): context deadline exceeded",
		"read tcp 10.0.0.1:443: connection reset by peer",
		`Post "https://model.example/v1/chat/completions": EOF`,
		"model HTTP 522: Connection timed out",
	} {
		if !isTransientVerificationFailure(message) {
			t.Fatalf("expected transient: %q", message)
		}
	}
	for _, message := range []string{
		"", "Agent 未保存复测结论，请查看会话后重新复测", "复测已停止或服务已关闭",
		"model HTTP 401: invalid api key", "model HTTP 400: bad request", "Agent 未能启动",
	} {
		if isTransientVerificationFailure(message) {
			t.Fatalf("expected terminal: %q", message)
		}
	}
	if verificationRetryBackoff(1) != verificationRetryBaseDelay || verificationRetryBackoff(2) != 2*verificationRetryBaseDelay || verificationRetryBackoff(20) != verificationRetryMaxDelay {
		t.Fatal("unexpected backoff schedule")
	}
}

func TestFindingVerificationReviewRetriesTransientGatewayFailure(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	finding, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*finding.TaskID)
	base := verificationExecution(t, s, task.ExplorationID, "transient-base", "Bash", "control")
	proof := verificationExecution(t, s, task.ExplorationID, "transient-proof", "Bash", "proof")
	if err := s.submitFindingValidation(ctx, finding.ID, verificationInput(base, proof)); err != nil {
		t.Fatal(err)
	}
	run := func(reason string) {
		t.Helper()
		retest, conversation, created, err := s.m.pg.CreateFindingRetest(ctx, finding.ID, "transient fixture", db.FindingRetestOptions{Purpose: "review"})
		if err != nil || !created {
			t.Fatal(err)
		}
		if started, err := s.m.pg.StartFindingRetest(ctx, retest.ID); err != nil || !started {
			t.Fatal(err)
		}
		if _, err = s.m.pg.Exec("UPDATE finding_review_queue SET state='running',conversation_id=$2 WHERE finding_id=$1", finding.ID, conversation.ID); err != nil {
			t.Fatal(err)
		}
		s.finishRetest(retest.ID, "failed", reason)
	}
	queue := func() (state string, retries int, delayed bool) {
		t.Helper()
		if err := s.m.pg.QueryRow("SELECT state,transient_retries,COALESCE(next_attempt_at>now(),false) FROM finding_review_queue WHERE finding_id=$1", finding.ID).Scan(&state, &retries, &delayed); err != nil {
			t.Fatal(err)
		}
		return
	}
	for attempt := 1; attempt <= verificationDefaultTransientRetries; attempt++ {
		run("model HTTP 503: Service temporarily unavailable")
		state, retries, delayed := queue()
		current, _ := s.m.pg.FindingVerification(ctx, finding.ID)
		if state != "pending" || retries != attempt || !delayed || current.State != "evidence_ready" {
			t.Fatalf("attempt %d: queue=%s retries=%d delayed=%v finding=%s", attempt, state, retries, delayed, current.State)
		}
	}
	run("llm stream idle timeout (4m0s without data): context deadline exceeded")
	state, _, _ := queue()
	current, _ := s.m.pg.FindingVerification(ctx, finding.ID)
	if state != "failed" || current.State != "inconclusive" {
		t.Fatalf("exhausted retries: queue=%s finding=%s", state, current.State)
	}
}

func TestFindingVerificationReviewDoesNotRetryNonTransientFailure(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	finding, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*finding.TaskID)
	base := verificationExecution(t, s, task.ExplorationID, "terminal-base", "Bash", "control")
	proof := verificationExecution(t, s, task.ExplorationID, "terminal-proof", "Bash", "proof")
	if err := s.submitFindingValidation(ctx, finding.ID, verificationInput(base, proof)); err != nil {
		t.Fatal(err)
	}
	retest, conversation, created, err := s.m.pg.CreateFindingRetest(ctx, finding.ID, "terminal fixture", db.FindingRetestOptions{Purpose: "review"})
	if err != nil || !created {
		t.Fatal(err)
	}
	if started, err := s.m.pg.StartFindingRetest(ctx, retest.ID); err != nil || !started {
		t.Fatal(err)
	}
	s.m.pg.Exec("UPDATE finding_review_queue SET state='running',conversation_id=$2 WHERE finding_id=$1", finding.ID, conversation.ID)
	s.finishRetest(retest.ID, "failed", "model HTTP 401: invalid api key")
	current, _ := s.m.pg.FindingVerification(ctx, finding.ID)
	if current.State != "inconclusive" {
		t.Fatalf("non-transient failure should stay terminal, got %s", current.State)
	}
}

func TestVerificationReviewRunContextCapsStreamIdle(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	clearSettings := func() {
		_, _ = s.m.pg.ExecContext(context.Background(), `DELETE FROM settings WHERE key IN ($1, $2)`, verificationStreamIdleKey, verificationHostConcurrencyKey)
	}
	clearSettings()
	t.Cleanup(clearSettings)
	retest, _, created, err := s.m.pg.CreateFindingRetest(ctx, record.FindingID, "review fixture", db.FindingRetestOptions{Purpose: "review"})
	if err != nil || !created {
		t.Fatal(err)
	}
	runCtx, cleanup, err := s.retestRunContext(ctx, retest)
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	if got := llm.StreamIdleCap(runCtx); got != time.Duration(verificationDefaultStreamIdle)*time.Second {
		t.Fatalf("review run must cap stream idle at default, got %s", got)
	}
	if err = s.m.pg.SetSetting(verificationStreamIdleKey, "5"); err != nil {
		t.Fatal(err)
	}
	if got := s.verificationStreamIdle(); got != verificationMinStreamIdle*time.Second {
		t.Fatalf("stream idle must clamp to min, got %s", got)
	}
	if err = s.m.pg.SetSetting(verificationHostConcurrencyKey, "99"); err != nil {
		t.Fatal(err)
	}
	if got := s.verificationHostConcurrency(); got != verificationMaxHostConcurrency {
		t.Fatalf("host concurrency must clamp to max, got %d", got)
	}
}
