package server

import (
	"strings"
	"testing"
	"time"

	"lansu/db"
)

func TestEffectiveVerificationLimitsThrottleDuringActiveMainTasks(t *testing.T) {
	// While primary attack workers are active, verification concurrency throttles
	// so retesters do not starve main workers on the shared LLM gateway.
	g, h := effectiveVerificationLimits(3, 2, 1)
	if g != 2 || h != 1 {
		t.Fatalf("active main task limits: got global=%d perHost=%d, want 2/1", g, h)
	}
	// When no main attack task is running, full configured limits are restored.
	gIdle, hIdle := effectiveVerificationLimits(3, 2, 0)
	if gIdle != 3 || hIdle != 2 {
		t.Fatalf("idle limits: got global=%d perHost=%d, want 3/2", gIdle, hIdle)
	}
	if verificationRetryBaseDelay != 30*time.Second {
		t.Fatalf("expected existing 30s transient verification retry base delay preserved, got %s", verificationRetryBaseDelay)
	}
	if verificationDefaultThinkingLevel != "off" {
		t.Fatalf("expected default review thinking level off to avoid reasoning queue latency, got %q", verificationDefaultThinkingLevel)
	}
	for _, msg := range []string{
		"upstream stream error: scheduler admission timeout",
		"scheduler admission timeout while waiting for gateway slot",
		"upstream stream error: capacity exceeded",
	} {
		if !isTransientVerificationFailure(msg) {
			t.Fatalf("expected scheduler admission / upstream stream error to be retried as transient: %q", msg)
		}
	}
}

func TestPendingReviewWorkerThrottleAndBacklogHint(t *testing.T) {
	ready := db.TaskFindingValidationSummary{Total: 6, Validated: 6, PendingReviews: 4}
	// First worker slot always stays runnable so uncovered routes keep advancing.
	if shouldThrottleWorkersForPendingReviews(ready, 0) {
		t.Fatalf("must not throttle when runningWorkers=0")
	}
	// Excess worker slots yield to background reviews once >=3 findings are all submitted & pending review.
	if !shouldThrottleWorkersForPendingReviews(ready, 1) {
		t.Fatalf("expected excess workers to yield when 6/6 submitted and 4 reviews pending")
	}
	// Early discovery (<3 findings) or unvalidated findings keep full worker concurrency.
	if shouldThrottleWorkersForPendingReviews(db.TaskFindingValidationSummary{Total: 2, Validated: 2, PendingReviews: 2}, 1) {
		t.Fatalf("must not throttle early discovery (<3 findings)")
	}
	if shouldThrottleWorkersForPendingReviews(db.TaskFindingValidationSummary{Total: 6, Validated: 5, PendingReviews: 4}, 1) {
		t.Fatalf("must not throttle when an unvalidated finding still needs submission")
	}
	if shouldThrottleWorkersForPendingReviews(db.TaskFindingValidationSummary{Total: 6, Validated: 6, PendingReviews: 0}, 1) {
		t.Fatalf("must not throttle once reviews drained")
	}
	hint := reviewBacklogHint(ready)
	if !strings.Contains(hint, "6/6") || !strings.Contains(hint, "4 条") {
		t.Fatalf("expected review backlog hint with counts, got %q", hint)
	}
	if reviewBacklogHint(db.TaskFindingValidationSummary{Total: 2, Validated: 2, PendingReviews: 1}) != "" {
		t.Fatalf("expected empty backlog hint below threshold")
	}
}

func TestValidationLiveToolFilterAndCategoryMetadata(t *testing.T) {
	if !db.IsLiveExecutionTool("Bash") || !db.IsLiveExecutionTool("http_get") || !db.IsLiveExecutionTool("batch_probe") {
		t.Fatalf("expected Bash/http_get/batch_probe to be recognized as live execution tools")
	}
	if db.IsLiveExecutionTool("record_fact") || db.IsLiveExecutionTool("Read") || db.IsLiveExecutionTool("save_investigation_progress") {
		t.Fatalf("expected record_fact/Read/save_investigation_progress to be excluded from live command evidence")
	}
	cat, checks := db.VerificationCategoryForVulnClass("IDOR 水平越权")
	if cat != "access_control" || len(checks) != 3 {
		t.Fatalf("expected access_control with 3 checks, got cat=%q checks=%v", cat, checks)
	}
}
