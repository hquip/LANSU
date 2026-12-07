package server

import "testing"

// Mirrors the scripted-LLM runaway: every planning round the workers return
// "exhausted" and facts+findings stays flat, so the breaker must trip at the limit.
func TestProgressGuardTripsOnFlatNoProgress(t *testing.T) {
	g := &progressGuard{}
	for i := 1; i < plannerNoProgressLimit; i++ {
		if g.observe(0, plannerNoProgressLimit) {
			t.Fatalf("breaker tripped early at round %d (limit %d)", i, plannerNoProgressLimit)
		}
	}
	if !g.observe(0, plannerNoProgressLimit) {
		t.Fatalf("breaker should trip at round %d", plannerNoProgressLimit)
	}
}

// A healthy run keeps finding new facts/findings and must never trip; once it
// stalls, the breaker trips after exactly `limit` flat rounds.
func TestProgressGuardResetsThenTripsOnStall(t *testing.T) {
	g := &progressGuard{}
	for i := 0; i < plannerNoProgressLimit*2; i++ {
		if g.observe(i+1, plannerNoProgressLimit) {
			t.Fatalf("breaker tripped on a progressing run at round %d", i)
		}
	}
	flat := g.last
	for i := 1; i < plannerNoProgressLimit; i++ {
		if g.observe(flat, plannerNoProgressLimit) {
			t.Fatalf("breaker tripped early during stall at %d", i)
		}
	}
	if !g.observe(flat, plannerNoProgressLimit) {
		t.Fatalf("breaker should trip after %d flat rounds following progress", plannerNoProgressLimit)
	}
}

// Hard-deleting an intent removes its facts, so the count can drop. Rounds that
// keep adding facts after the drop are progress and must not trip the breaker.
func TestProgressGuardRebasesAfterCountDrop(t *testing.T) {
	g := &progressGuard{}
	g.observe(30, plannerNoProgressLimit)
	g.observe(10, plannerNoProgressLimit)
	for i := 1; i <= plannerNoProgressLimit*2; i++ {
		if g.observe(10+i, plannerNoProgressLimit) {
			t.Fatalf("breaker tripped on a growing run after a deletion at round %d", i)
		}
	}
}

func TestProgressGuardFindingStallEmitsPeriodicPivot(t *testing.T) {
	g := &progressGuard{}
	for i := 1; i < plannerFindingStallPivotStep; i++ {
		if stage, hint := g.observeFindings(0); stage != "" || hint != "" {
			t.Fatalf("unexpected finding_stall hint early at round %d", i)
		}
	}
	if stage, hint := g.observeFindings(0); stage != "finding_stall" || hint == "" {
		t.Fatalf("expected finding_stall hint at round %d, got stage=%q", plannerFindingStallPivotStep, stage)
	}
	if stage, _ := g.observeFindings(1); stage != "" || g.findingMisses != 0 {
		t.Fatalf("new finding must reset findingMisses, got stage=%q misses=%d", stage, g.findingMisses)
	}
}
