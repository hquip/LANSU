package agent

import (
	"testing"
	"time"
)

func TestStreamThrottleArmsThenFires(t *testing.T) {
	th := &streamThrottle{interval: 500 * time.Millisecond}
	t0 := time.Unix(0, 0)
	if th.due(t0) {
		t.Fatal("first call must only arm the throttle, not fire")
	}
	if th.due(t0.Add(100 * time.Millisecond)) {
		t.Fatal("must not fire before the interval elapses")
	}
	if !th.due(t0.Add(500 * time.Millisecond)) {
		t.Fatal("must fire once the interval has elapsed")
	}
	if th.due(t0.Add(700 * time.Millisecond)) {
		t.Fatal("must not fire again within the next interval")
	}
	if !th.due(t0.Add(1100 * time.Millisecond)) {
		t.Fatal("must fire again after another interval")
	}
}

// A burst of deltas arriving within one interval (as fast test fixtures do) emits
// no partial, so existing capture behavior and fixtures are unchanged.
func TestStreamThrottleSilentWithinInterval(t *testing.T) {
	th := &streamThrottle{interval: 500 * time.Millisecond}
	now := time.Unix(0, 0)
	fired := 0
	for i := 0; i < 50; i++ {
		if th.due(now) {
			fired++
		}
		now = now.Add(time.Millisecond)
	}
	if fired != 0 {
		t.Fatalf("expected no partials within one interval, got %d", fired)
	}
}
