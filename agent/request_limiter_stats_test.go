package agent

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestRequestLimiterStatsPreserveAdmissionAndCancellation(t *testing.T) {
	l := &RequestLimiter{}
	if err := l.configure(1, 0); err != nil {
		t.Fatal(err)
	}
	if err := l.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 20*time.Millisecond)
	defer cancel()
	if err := l.wait(ctx); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("cancellation changed", err)
	}
	stats := l.Stats()
	if stats.Admitted != 1 || stats.Delayed != 1 || stats.CumulativeWaitSeconds <= 0 {
		t.Fatal("limiter wait statistics incorrect", stats)
	}
	if err := l.configure(0, 0); err != nil {
		t.Fatal(err)
	}
	if err := l.wait(t.Context()); err != nil {
		t.Fatal(err)
	}
	after := l.Stats()
	if after.Admitted != 2 || after.Delayed != stats.Delayed || after.CumulativeWaitSeconds != stats.CumulativeWaitSeconds {
		t.Fatal("reconfiguration reset history or counted an unqueued call", after)
	}
}
