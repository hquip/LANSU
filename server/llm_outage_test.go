package server

import (
	"errors"
	"testing"
	"time"
)

func TestLLMOutageGuardTripBackoffHalfOpenAndReset(t *testing.T) {
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	g := &llmOutageGuard{nowFn: func() time.Time { return now }}
	err503 := errors.New("model HTTP 503: Service temporarily unavailable")

	// First 4 failures stay closed.
	for i := 1; i < llmOutageTripThreshold; i++ {
		tripped, wait, cnt := g.RecordInfraFailure(err503)
		if tripped || wait != 0 || cnt != i {
			t.Fatalf("failure %d: tripped=%v wait=%v cnt=%d", i, tripped, wait, cnt)
		}
		if ok, _, _, _ := g.AcquireCall(); !ok {
			t.Fatalf("expected circuit still closed at failure %d", i)
		}
	}

	// 5th consecutive failure trips the circuit with 1m cooldown.
	tripped, wait, cnt := g.RecordInfraFailure(err503)
	if !tripped || wait != 1*time.Minute || cnt != llmOutageTripThreshold {
		t.Fatalf("expected trip with 1m wait, got tripped=%v wait=%v cnt=%d", tripped, wait, cnt)
	}
	if !g.Active() {
		t.Fatal("expected outage guard active after trip")
	}

	// During cooldown, callers are blocked.
	now = now.Add(30 * time.Second)
	if ok, rem, lastErr, _ := g.AcquireCall(); ok || rem != 30*time.Second || lastErr == "" {
		t.Fatalf("expected blocked during cooldown (rem=30s), got ok=%v rem=%v err=%q", ok, rem, lastErr)
	}

	// After cooldown elapses, exactly ONE half-open probe is admitted.
	now = now.Add(31 * time.Second)
	ok1, _, _, isProbe1 := g.AcquireCall()
	if !ok1 || !isProbe1 {
		t.Fatalf("expected single half-open probe admitted, got ok=%v probe=%v", ok1, isProbe1)
	}
	if ok2, wait2, _, _ := g.AcquireCall(); ok2 || wait2 != llmOutageHalfOpenWait {
		t.Fatalf("expected concurrent caller deferred while probe in flight, got ok=%v wait=%v", ok2, wait2)
	}

	// Probe fails -> steps up backoff to 2m.
	tripped2, wait2, _ := g.RecordInfraFailure(err503)
	if !tripped2 || wait2 != 2*time.Minute {
		t.Fatalf("expected 2m backoff step-up, got tripped=%v wait=%v", tripped2, wait2)
	}

	// Success recovers circuit immediately.
	now = now.Add(3 * time.Minute)
	if ok, _, _, isProbe := g.AcquireCall(); !ok || !isProbe {
		t.Fatalf("expected second probe admitted")
	}
	if !g.RecordSuccess() {
		t.Fatal("expected RecordSuccess to report recovered=true")
	}
	if g.Active() {
		t.Fatal("expected circuit closed after recovery")
	}

	// Manual Reset clears an active outage immediately.
	for i := 0; i < llmOutageTripThreshold; i++ {
		g.RecordInfraFailure(err503)
	}
	if !g.Active() {
		t.Fatal("expected active before Reset")
	}
	g.Reset()
	if g.Active() {
		t.Fatal("expected inactive after Reset")
	}
}
