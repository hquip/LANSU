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
	flat := g.best
	for i := 1; i < plannerNoProgressLimit; i++ {
		if g.observe(flat, plannerNoProgressLimit) {
			t.Fatalf("breaker tripped early during stall at %d", i)
		}
	}
	if !g.observe(flat, plannerNoProgressLimit) {
		t.Fatalf("breaker should trip after %d flat rounds following progress", plannerNoProgressLimit)
	}
}
