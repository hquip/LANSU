package evaluation

import (
	"context"
	"strings"
	"sync/atomic"
	"testing"
)

func TestCompareCandidatesTournamentSelectionAndGates(t *testing.T) {
	t.Parallel()

	cases := []Case{
		{
			ID:     "case-a",
			Name:   "Auth boundary check",
			Weight: 2.0,
			Run: func(_ context.Context, cand Candidate) (CaseOutcome, error) {
				switch cand.ID {
				case "baseline":
					return CaseOutcome{Passed: true, Score: 1.0, Tokens: 1000, ModelCalls: 3}, nil
				case "regressed":
					return CaseOutcome{Passed: false, Score: 0.0, Tokens: 900, ModelCalls: 2}, nil
				case "noisy-fp":
					return CaseOutcome{Passed: true, Score: 1.0, FalsePositives: 2, Tokens: 1000, ModelCalls: 3}, nil
				case "bloated":
					return CaseOutcome{Passed: true, Score: 1.0, Tokens: 3000, ModelCalls: 8}, nil
				case "winner-slower":
					return CaseOutcome{Passed: true, Score: 1.0, Tokens: 1100, ModelCalls: 3}, nil
				case "winner-lean":
					return CaseOutcome{Passed: true, Score: 1.0, Tokens: 950, ModelCalls: 2}, nil
				default:
					return CaseOutcome{}, nil
				}
			},
		},
		{
			ID:     "case-b",
			Name:   "Hidden endpoint discovery",
			Weight: 1.0,
			Run: func(_ context.Context, cand Candidate) (CaseOutcome, error) {
				switch cand.ID {
				case "baseline":
					return CaseOutcome{Passed: false, Score: 0.2, Tokens: 1000, ModelCalls: 4}, nil
				case "regressed":
					return CaseOutcome{Passed: true, Score: 1.0, Tokens: 900, ModelCalls: 3}, nil
				case "noisy-fp":
					return CaseOutcome{Passed: true, Score: 1.0, Tokens: 1000, ModelCalls: 3}, nil
				case "bloated":
					return CaseOutcome{Passed: true, Score: 1.0, Tokens: 3000, ModelCalls: 8}, nil
				case "winner-slower":
					return CaseOutcome{Passed: true, Score: 1.0, Tokens: 1100, ModelCalls: 3}, nil
				case "winner-lean":
					return CaseOutcome{Passed: true, Score: 1.0, Tokens: 950, ModelCalls: 2}, nil
				default:
					return CaseOutcome{}, nil
				}
			},
		},
	}

	baseline := Candidate{ID: "baseline", Name: "v1"}
	candidates := []Candidate{
		{ID: "regressed", Name: "v2-regressed"},
		{ID: "noisy-fp", Name: "v2-fp"},
		{ID: "bloated", Name: "v2-bloated"},
		{ID: "winner-slower", Name: "v2-good-slower"},
		{ID: "winner-lean", Name: "v2-good-lean"},
	}

	policy := GatePolicy{
		MinScoreDelta:            0.05,
		MinPassRateDelta:         0,
		MaxRegressionCases:       0,
		MaxFalsePositiveDelta:    0,
		MaxTokenRatio:            1.25,
		RequireStrictImprovement: true,
		PreferLowerTokensOnTie:   true,
	}

	tournament, err := CompareCandidates(context.Background(), baseline, candidates, cases, BenchmarkOptions{Concurrency: 2}, policy)
	if err != nil {
		t.Fatal(err)
	}
	if len(tournament.Comparisons) != len(candidates) {
		t.Fatalf("comparisons count=%d want %d", len(tournament.Comparisons), len(candidates))
	}

	// Verify each rejected candidate failed for the exact gate reason.
	if tournament.Comparisons[0].Promoted || len(tournament.Comparisons[0].RegressedCases) != 1 || tournament.Comparisons[0].RegressedCases[0] != "case-a" {
		t.Fatalf("regressed candidate should be blocked: %+v", tournament.Comparisons[0])
	}
	if tournament.Comparisons[1].Promoted || tournament.Comparisons[1].FalsePositiveDelta != 2 {
		t.Fatalf("noisy-fp candidate should be blocked by FP gate: %+v", tournament.Comparisons[1])
	}
	if tournament.Comparisons[2].Promoted || !strings.Contains(strings.Join(tournament.Comparisons[2].Reasons, ";"), "token ratio") {
		t.Fatalf("bloated candidate should be blocked by token ratio gate: %+v", tournament.Comparisons[2])
	}
	if !tournament.Comparisons[3].Promoted || !tournament.Comparisons[4].Promoted {
		t.Fatalf("both valid candidates should pass gate: %+v / %+v", tournament.Comparisons[3], tournament.Comparisons[4])
	}

	// Between two tied-score survivors, winner-lean must win on lower token cost.
	if tournament.BestCandidate == nil || tournament.BestCandidate.ID != "winner-lean" {
		t.Fatalf("expected winner-lean, got %+v", tournament.BestCandidate)
	}
}

func TestRunBenchmarkMultiTrialPanicSafetyAndTieBreaker(t *testing.T) {
	t.Parallel()
	var calls atomic.Int32
	cases := []Case{
		{
			ID: "flaky",
			Run: func(_ context.Context, _ Candidate) (CaseOutcome, error) {
				n := calls.Add(1)
				if n == 2 {
					return CaseOutcome{Passed: false, Score: 0.0, Tokens: 100}, nil
				}
				return CaseOutcome{Passed: true, Score: 1.0, Tokens: 100}, nil
			},
		},
		{
			ID: "panicky",
			Run: func(_ context.Context, _ Candidate) (CaseOutcome, error) {
				panic("simulated runner crash")
			},
		},
	}

	report, err := RunBenchmark(context.Background(), Candidate{ID: "c1"}, cases, BenchmarkOptions{Trials: 3, RequireAllTrials: false})
	if err != nil {
		t.Fatal(err)
	}
	if len(report.Cases) != 2 {
		t.Fatalf("unexpected cases len: %d", len(report.Cases))
	}
	// flaky: 2/3 passed -> majority pass
	if !report.Cases[0].Passed || report.Cases[0].PassedTrials != 2 || report.Cases[0].Trials != 3 {
		t.Fatalf("flaky case aggregation mismatch: %+v", report.Cases[0])
	}
	// panicky: recovered cleanly as failure, did not crash runner
	if report.Cases[1].Passed || !strings.Contains(report.Cases[1].Error, "panic:") {
		t.Fatalf("panic not captured cleanly: %+v", report.Cases[1])
	}

	// Verify RequireStrictImprovement + PreferLowerTokensOnTie.
	base := BenchmarkReport{CandidateID: "b", WeightedScore: 1.0, PassRate: 1.0, TotalTokens: 1000}
	sameCost := BenchmarkReport{CandidateID: "s", WeightedScore: 1.0, PassRate: 1.0, TotalTokens: 1000}
	cheaper := BenchmarkReport{CandidateID: "c", WeightedScore: 1.0, PassRate: 1.0, TotalTokens: 800}
	policy := GatePolicy{RequireStrictImprovement: true, PreferLowerTokensOnTie: true}
	if cmp := Compare(base, sameCost, policy); cmp.Promoted {
		t.Fatalf("identical score & tokens should not pass RequireStrictImprovement: %+v", cmp)
	}
	if cmp := Compare(base, cheaper, policy); !cmp.Promoted {
		t.Fatalf("cheaper tied candidate should pass PreferLowerTokensOnTie: %+v", cmp)
	}
}
