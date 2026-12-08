package server

import "testing"

// Duplicate/low-value facts must not register as progress: the weighted score
// counts deduped facts only, so re-emitting the same fact leaves the score flat.
// A confirmed finding or a widened attack surface, by contrast, outweighs raw facts.
func TestProgressSampleScoreWeightsEffectiveGain(t *testing.T) {
	if got := (progressSample{distinctFacts: 5}).score(); got != 5*weightDistinctFact {
		t.Fatalf("distinct-fact score = %d", got)
	}
	// A single confirmed finding must outweigh a pile of plain facts.
	if (progressSample{confirmedFindings: 1}).score() <= (progressSample{distinctFacts: 5}).score() {
		t.Fatal("a confirmed finding should outweigh 5 plain facts")
	}
	// Progression candidate → evidence_ready → confirmed is strictly increasing gain.
	cand := (progressSample{candidateFindings: 1}).score()
	ev := (progressSample{evidenceReady: 1}).score()
	conf := (progressSample{confirmedFindings: 1}).score()
	if !(cand < ev && ev < conf) {
		t.Fatalf("finding progression not strictly increasing: %d %d %d", cand, ev, conf)
	}
	// A widened attack surface counts as gain.
	if (progressSample{attackSurface: 2}).score() != 2*weightAttackSurface {
		t.Fatal("attack-surface not weighted")
	}
}

// Threshold adapts to attack-surface size: pinpoint targets pivot/trip sooner, broad
// scopes get more patience; and the smallest limit must still leave room for the
// blindspot pivot to fire.
func TestAdaptiveNoProgressLimit(t *testing.T) {
	if adaptiveNoProgressLimit(1) != plannerNoProgressLimitSmall {
		t.Fatalf("small surface limit = %d", adaptiveNoProgressLimit(1))
	}
	if adaptiveNoProgressLimit(10) != plannerNoProgressLimit {
		t.Fatalf("mid surface limit = %d", adaptiveNoProgressLimit(10))
	}
	if adaptiveNoProgressLimit(100) != plannerNoProgressLimitLarge {
		t.Fatalf("large surface limit = %d", adaptiveNoProgressLimit(100))
	}
	if plannerNoProgressLimitSmall <= plannerBlindspotMisses {
		t.Fatal("smallest limit must exceed the blindspot pivot miss count")
	}
}

// A run that only re-emits duplicate facts keeps the weighted score flat and must
// trip the breaker at the (adaptive) limit instead of spinning forever.
func TestProgressGuardTripsOnRepeatedFactSpin(t *testing.T) {
	g := &progressGuard{}
	s := progressSample{distinctFacts: 3, attackSurface: 2}
	limit := adaptiveNoProgressLimit(s.attackSurface)
	g.observe(s.score(), limit) // establish the baseline; re-emitting the same facts yields no growth
	var tripped bool
	for i := 0; i < limit; i++ {
		tripped = g.observe(s.score(), limit)
	}
	if !tripped {
		t.Fatalf("repeated-fact spin did not trip at limit %d", limit)
	}
}

// Landing effective gain (a confirmed finding) after a stall must reset the streak.
func TestProgressGuardResetsOnEffectiveGain(t *testing.T) {
	g := &progressGuard{}
	limit := plannerNoProgressLimit
	g.observe((progressSample{distinctFacts: 2}).score(), limit)
	g.observe((progressSample{distinctFacts: 2}).score(), limit)
	if g.observe((progressSample{distinctFacts: 2, confirmedFindings: 1}).score(), limit) {
		t.Fatal("effective gain must not trip the breaker")
	}
	if g.misses != 0 {
		t.Fatalf("effective gain must reset the miss streak, got %d", g.misses)
	}
}
