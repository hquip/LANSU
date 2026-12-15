package server

import (
	"testing"
	"time"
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
}
