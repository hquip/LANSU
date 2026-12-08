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
	if plannerNoProgressLimitSmall <= plannerBrainstormMisses {
		t.Fatal("smallest limit must exceed the brainstorm pivot miss count")
	}
	if (progressSample{attackSurface: 0}).noProgressLimit() != plannerNoProgressLimit {
		t.Fatal("unknown attack surface must keep the default patience")
	}
	if (progressSample{attackSurface: 1, surfaceKnown: true}).noProgressLimit() != plannerNoProgressLimitSmall {
		t.Fatal("known small surface must use the small limit")
	}
}

// Both pivots must fire before a small target trips.
func TestSmallTargetGetsBothPivotsBeforeTrip(t *testing.T) {
	g := &progressGuard{}
	s := progressSample{distinctFacts: 1, attackSurface: 1, surfaceKnown: true}
	limit := s.noProgressLimit()
	g.observeSample(s, limit)
	stages := map[string]bool{}
	for i := 0; i < limit; i++ {
		if g.observeSample(s, limit) {
			break
		}
		if stage, _ := g.pivotHint(); stage != "" {
			stages[stage] = true
		}
	}
	if !stages["blindspot"] || !stages["brainstorm"] {
		t.Fatalf("small target skipped a pivot: %v", stages)
	}
}

// Confirming one finding while another evidence-ready one is dismissed in the same
// round lowers the score but is still effective gain and must reset the streak.
func TestProgressGuardConfirmAmidDismissalIsGain(t *testing.T) {
	g := &progressGuard{}
	limit := plannerNoProgressLimit
	g.observeSample(progressSample{evidenceReady: 2, surfaceKnown: true}, limit)
	g.observeSample(progressSample{evidenceReady: 2, surfaceKnown: true}, limit)
	next := progressSample{confirmedFindings: 1, surfaceKnown: true}
	if next.score() >= (progressSample{evidenceReady: 2}).score() {
		t.Fatal("test premise: score should drop")
	}
	g.observeSample(next, limit)
	if g.misses != 0 {
		t.Fatalf("confirmation amid dismissal must reset the streak, got %d", g.misses)
	}
}

// Demoting an evidence-ready finding back to candidate (review ruled it inconclusive)
// raises the candidate bucket but is a regression, not gain: it must not reset the streak.
func TestProgressGuardFindingDemotionIsNotGain(t *testing.T) {
	g := &progressGuard{}
	limit := plannerNoProgressLimit
	g.observeSample(progressSample{evidenceReady: 1, findingsSeen: 1, surfaceKnown: true}, limit)
	g.observeSample(progressSample{candidateFindings: 1, findingsSeen: 1, surfaceKnown: true}, limit)
	if g.misses != 1 {
		t.Fatalf("finding demotion must count as a miss, got %d", g.misses)
	}
	// A genuinely new candidate (findingsSeen grows) is still gain.
	g.observeSample(progressSample{candidateFindings: 2, findingsSeen: 2, surfaceKnown: true}, limit)
	if g.misses != 0 {
		t.Fatalf("a new candidate finding must reset the streak, got %d", g.misses)
	}
}

// A new candidate recorded while an evidence-ready finding is dismissed in the same
// interval leaves the live buckets flat-or-lower, but it is still a new finding.
func TestProgressGuardNewCandidateAmidDismissalIsGain(t *testing.T) {
	g := &progressGuard{}
	limit := plannerNoProgressLimit
	g.observeSample(progressSample{evidenceReady: 1, findingsSeen: 1, surfaceKnown: true}, limit)
	g.observeSample(progressSample{evidenceReady: 1, findingsSeen: 1, surfaceKnown: true}, limit)
	g.observeSample(progressSample{candidateFindings: 1, findingsSeen: 2, surfaceKnown: true}, limit)
	if g.misses != 0 {
		t.Fatalf("new candidate amid a dismissal must reset the streak, got %d", g.misses)
	}
}

// A failed asset read must neither count as a surface drop nor, on recovery, as gain.
func TestProgressGuardUnknownSurfaceCarriesForward(t *testing.T) {
	g := &progressGuard{}
	limit := plannerNoProgressLimit
	g.observeSample(progressSample{distinctFacts: 1, attackSurface: 10, surfaceKnown: true}, limit)
	g.observeSample(progressSample{distinctFacts: 1}, limit)
	g.observeSample(progressSample{distinctFacts: 1, attackSurface: 10, surfaceKnown: true}, limit)
	if g.misses != 2 {
		t.Fatalf("surface read failure/recovery must not register as gain, misses=%d", g.misses)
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
