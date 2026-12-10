package server

import (
	"strings"
	"testing"
	"time"
)

func TestStallReviewTrackerWindowAndHighCritReset(t *testing.T) {
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	tr := newStallReviewTracker()
	tr.minActive = 20 * time.Minute
	tr.minRounds = 3
	tr.nowFn = func() time.Time { return now }

	// Round 1 initializes baseline -> never fires early.
	if stage, prompt := tr.Observe(0); stage != "" || prompt != "" {
		t.Fatalf("unexpected early fire on round 1: %q", stage)
	}
	// Advance 8m (round 2): below threshold.
	now = now.Add(8 * time.Minute)
	if stage, _ := tr.Observe(0); stage != "" {
		t.Fatalf("unexpected fire at 8m/round 2: %q", stage)
	}
	// Advance 8m (round 3): active=16m < 20m -> still silent.
	now = now.Add(8 * time.Minute)
	if stage, _ := tr.Observe(0); stage != "" {
		t.Fatalf("unexpected fire at 16m/round 3: %q", stage)
	}
	// Advance 5m (round 4): active=21m >= 20m, rounds=4 >= 3 -> fires once!
	now = now.Add(5 * time.Minute)
	stage, prompt := tr.Observe(0)
	if stage != "metacognitive_stall" || !strings.Contains(prompt, "元认知剑走偏锋破局") {
		t.Fatalf("expected metacognitive_stall trigger, got stage=%q", stage)
	}
	// Subsequent round in same window must not re-fire.
	now = now.Add(5 * time.Minute)
	if stage2, _ := tr.Observe(0); stage2 != "" {
		t.Fatalf("must not fire twice in same window, got %q", stage2)
	}
	// New high/critical finding resets the window completely.
	now = now.Add(1 * time.Minute)
	if stage3, _ := tr.Observe(1); stage3 != "" {
		t.Fatalf("finding reset must not fire, got %q", stage3)
	}
	// Long pause gap (e.g. 2 hours) is clamped to maxStallSampleStep (10m), so 1 round after pause does NOT falsely fire!
	now = now.Add(2 * time.Hour)
	if stage4, _ := tr.Observe(1); stage4 != "" {
		t.Fatalf("long pause gap must be clamped and not falsely fire, got %q", stage4)
	}
	// 2 more active steps (each 6m) -> total active 10+6+6=22m, rounds=3 -> fires cleanly for new window!
	now = now.Add(6 * time.Minute)
	if stage5, _ := tr.Observe(1); stage5 != "" {
		t.Fatalf("expected round 2 after reset to stay silent, got %q", stage5)
	}
	now = now.Add(6 * time.Minute)
	if stage6, _ := tr.Observe(1); stage6 != "metacognitive_stall" {
		t.Fatalf("expected second window fire after reset, got %q", stage6)
	}
}
