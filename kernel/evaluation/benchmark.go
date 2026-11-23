package evaluation

import (
	"context"
	"errors"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
)

// Candidate describes one prompt, skill, or configuration variant under evaluation.
type Candidate struct {
	ID           string            `json:"id"`
	Name         string            `json:"name,omitempty"`
	SystemPrompt string            `json:"system_prompt,omitempty"`
	Skills       []string          `json:"skills,omitempty"`
	Params       map[string]any    `json:"params,omitempty"`
	Metadata     map[string]string `json:"metadata,omitempty"`
}

// CaseOutcome captures objective verifier output from one case trial.
type CaseOutcome struct {
	Passed              bool               `json:"passed"`
	Score               float64            `json:"score"`
	FalsePositives      int                `json:"false_positives,omitempty"`
	ManualInterventions int                `json:"manual_interventions,omitempty"`
	ModelCalls          int                `json:"model_calls,omitempty"`
	Tokens              int                `json:"tokens,omitempty"`
	DurationMS          int64              `json:"duration_ms,omitempty"`
	Metrics             map[string]float64 `json:"metrics,omitempty"`
	Error               string             `json:"error,omitempty"`
}

// Case is one repeatable, domain-agnostic evaluation task.
type Case struct {
	ID       string
	Name     string
	Tags     []string
	Weight   float64
	Metadata map[string]any
	Run      func(ctx context.Context, candidate Candidate) (CaseOutcome, error)
}

// BenchmarkOptions controls execution concurrency and trial repetition.
type BenchmarkOptions struct {
	Concurrency      int
	Trials           int
	RequireAllTrials bool
}

// CaseResult aggregates one or more trials of a single Case.
type CaseResult struct {
	CaseID              string             `json:"case_id"`
	CaseName            string             `json:"case_name,omitempty"`
	Weight              float64            `json:"weight"`
	Trials              int                `json:"trials"`
	PassedTrials        int                `json:"passed_trials"`
	Passed              bool               `json:"passed"`
	PassRate            float64            `json:"pass_rate"`
	Score               float64            `json:"score"`
	FalsePositives      int                `json:"false_positives,omitempty"`
	ManualInterventions int                `json:"manual_interventions,omitempty"`
	ModelCalls          int                `json:"model_calls,omitempty"`
	Tokens              int                `json:"tokens,omitempty"`
	DurationMS          int64              `json:"duration_ms,omitempty"`
	Metrics             map[string]float64 `json:"metrics,omitempty"`
	Error               string             `json:"error,omitempty"`
}

// BenchmarkReport summarizes one Candidate's performance across a Case suite.
type BenchmarkReport struct {
	CandidateID         string       `json:"candidate_id"`
	CandidateName       string       `json:"candidate_name,omitempty"`
	Trials              int          `json:"trials"`
	TotalCases          int          `json:"total_cases"`
	PassedCases         int          `json:"passed_cases"`
	PassRate            float64      `json:"pass_rate"`
	WeightedScore       float64      `json:"weighted_score"`
	FalsePositives      int          `json:"false_positives"`
	ManualInterventions int          `json:"manual_interventions"`
	TotalModelCalls     int          `json:"total_model_calls"`
	TotalTokens         int          `json:"total_tokens"`
	TotalDurationMS     int64        `json:"total_duration_ms"`
	AvgModelCalls       float64      `json:"avg_model_calls"`
	AvgTokens           float64      `json:"avg_tokens"`
	Cases               []CaseResult `json:"cases"`
}

// GatePolicy defines survival and promotion rules when comparing a candidate
// against a baseline report.
type GatePolicy struct {
	MinScoreDelta            float64
	MinPassRateDelta         float64
	MaxRegressionCases       int     // 0 = zero regressions allowed; <0 = unlimited
	MaxFalsePositiveDelta    int     // 0 = false positives must not increase; <0 = unlimited
	MaxTokenRatio            float64 // 0 = unlimited; e.g. 1.25 allows <=25% token increase
	RequireStrictImprovement bool
	PreferLowerTokensOnTie   bool
}

// Comparison records the structured diff and promotion decision between a
// baseline report and a candidate report.
type Comparison struct {
	BaselineID         string   `json:"baseline_id"`
	CandidateID        string   `json:"candidate_id"`
	Promoted           bool     `json:"promoted"`
	ScoreDelta         float64  `json:"score_delta"`
	PassRateDelta      float64  `json:"pass_rate_delta"`
	FalsePositiveDelta int      `json:"false_positive_delta"`
	TokenDelta         int      `json:"token_delta"`
	TokenRatio         float64  `json:"token_ratio,omitempty"`
	ImprovedCases      []string `json:"improved_cases,omitempty"`
	RegressedCases     []string `json:"regressed_cases,omitempty"`
	UnchangedPass      int      `json:"unchanged_pass"`
	UnchangedFail      int      `json:"unchanged_fail"`
	Reasons            []string `json:"reasons,omitempty"`
}

// TournamentResult aggregates baseline, candidates, comparisons, and the
// highest-ranked promoted winner (nil if no candidate passes GatePolicy).
type TournamentResult struct {
	Baseline       BenchmarkReport   `json:"baseline"`
	Candidates     []BenchmarkReport `json:"candidates"`
	Comparisons    []Comparison      `json:"comparisons"`
	BestCandidate  *Candidate        `json:"best_candidate,omitempty"`
	BestReport     *BenchmarkReport  `json:"best_report,omitempty"`
	BestComparison *Comparison       `json:"best_comparison,omitempty"`
}

// RunBenchmark evaluates one Candidate across a pluggable Case slice and returns
// deterministic case-ordered results.
func RunBenchmark(ctx context.Context, candidate Candidate, cases []Case, opts BenchmarkOptions) (BenchmarkReport, error) {
	if len(cases) == 0 {
		return BenchmarkReport{}, errors.New("at least one evaluation case is required")
	}
	seenIDs := make(map[string]struct{}, len(cases))
	for i, c := range cases {
		id := strings.TrimSpace(c.ID)
		if id == "" {
			return BenchmarkReport{}, fmt.Errorf("case[%d] missing id", i)
		}
		if _, dup := seenIDs[id]; dup {
			return BenchmarkReport{}, fmt.Errorf("duplicate case id %q", id)
		}
		seenIDs[id] = struct{}{}
		if c.Run == nil {
			return BenchmarkReport{}, fmt.Errorf("case %q missing Run handler", id)
		}
	}
	trials := opts.Trials
	if trials <= 0 {
		trials = 1
	}
	concurrency := opts.Concurrency
	if concurrency <= 0 {
		concurrency = 1
	}
	if concurrency > len(cases) {
		concurrency = len(cases)
	}

	results := make([]CaseResult, len(cases))
	work := make(chan int, len(cases))
	for i := range cases {
		work <- i
	}
	close(work)

	var wg sync.WaitGroup
	var firstErr error
	var errMu sync.Mutex
	recordErr := func(err error) {
		if err == nil {
			return
		}
		errMu.Lock()
		if firstErr == nil {
			firstErr = err
		}
		errMu.Unlock()
	}

	for w := 0; w < concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for idx := range work {
				if err := ctx.Err(); err != nil {
					recordErr(err)
					return
				}
				results[idx] = runCaseTrials(ctx, candidate, cases[idx], trials, opts.RequireAllTrials)
			}
		}()
	}
	wg.Wait()
	if firstErr != nil {
		return BenchmarkReport{}, firstErr
	}

	report := BenchmarkReport{
		CandidateID:   strings.TrimSpace(candidate.ID),
		CandidateName: strings.TrimSpace(candidate.Name),
		Trials:        trials,
		TotalCases:    len(results),
		Cases:         results,
	}
	var totalWeight, weightedSum float64
	for _, r := range results {
		if r.Passed {
			report.PassedCases++
		}
		totalWeight += r.Weight
		weightedSum += r.Score * r.Weight
		report.FalsePositives += r.FalsePositives
		report.ManualInterventions += r.ManualInterventions
		report.TotalModelCalls += r.ModelCalls
		report.TotalTokens += r.Tokens
		report.TotalDurationMS += r.DurationMS
	}
	report.PassRate = float64(report.PassedCases) / float64(report.TotalCases)
	if totalWeight > 0 {
		report.WeightedScore = weightedSum / totalWeight
	}
	report.AvgModelCalls = float64(report.TotalModelCalls) / float64(report.TotalCases)
	report.AvgTokens = float64(report.TotalTokens) / float64(report.TotalCases)
	return report, nil
}

func runCaseTrials(ctx context.Context, candidate Candidate, c Case, trials int, requireAll bool) CaseResult {
	weight := c.Weight
	if weight <= 0 {
		weight = 1
	}
	res := CaseResult{
		CaseID:   strings.TrimSpace(c.ID),
		CaseName: strings.TrimSpace(c.Name),
		Weight:   weight,
		Trials:   trials,
	}
	metricSums := map[string]float64{}
	metricCounts := map[string]int{}
	var scoreSum float64
	var errs []string
	for t := 0; t < trials; t++ {
		start := time.Now()
		outcome, err := invokeCaseSafely(ctx, c, candidate)
		elapsed := time.Since(start).Milliseconds()
		if outcome.DurationMS <= 0 {
			outcome.DurationMS = elapsed
		}
		if err != nil {
			outcome.Passed = false
			if outcome.Error == "" {
				outcome.Error = err.Error()
			}
		}
		score := outcome.Score
		if score == 0 && outcome.Passed {
			score = 1
		}
		if score < 0 {
			score = 0
		}
		if score > 1 {
			score = 1
		}
		if outcome.Passed {
			res.PassedTrials++
		}
		scoreSum += score
		res.FalsePositives += max(0, outcome.FalsePositives)
		res.ManualInterventions += max(0, outcome.ManualInterventions)
		res.ModelCalls += max(0, outcome.ModelCalls)
		res.Tokens += max(0, outcome.Tokens)
		res.DurationMS += max(int64(0), outcome.DurationMS)
		for k, v := range outcome.Metrics {
			metricSums[k] += v
			metricCounts[k]++
		}
		if strings.TrimSpace(outcome.Error) != "" {
			errs = append(errs, strings.TrimSpace(outcome.Error))
		}
	}
	res.PassRate = float64(res.PassedTrials) / float64(trials)
	res.Score = scoreSum / float64(trials)
	if requireAll {
		res.Passed = res.PassedTrials == trials
	} else {
		res.Passed = res.PassedTrials*2 >= trials
	}
	if len(metricSums) > 0 {
		res.Metrics = make(map[string]float64, len(metricSums))
		for k, sum := range metricSums {
			res.Metrics[k] = sum / float64(metricCounts[k])
		}
	}
	if len(errs) > 0 {
		res.Error = strings.Join(errs, "; ")
	}
	return res
}

func invokeCaseSafely(ctx context.Context, c Case, candidate Candidate) (outcome CaseOutcome, err error) {
	defer func() {
		if r := recover(); r != nil {
			outcome = CaseOutcome{Passed: false, Error: fmt.Sprintf("panic: %v", r)}
			err = fmt.Errorf("case %s panicked: %v", c.ID, r)
		}
	}()
	return c.Run(ctx, candidate)
}

const scoreEpsilon = 1e-9

// Compare evaluates a candidate report against a baseline report under GatePolicy.
func Compare(baseline, candidate BenchmarkReport, policy GatePolicy) Comparison {
	cmp := Comparison{
		BaselineID:         baseline.CandidateID,
		CandidateID:        candidate.CandidateID,
		ScoreDelta:         candidate.WeightedScore - baseline.WeightedScore,
		PassRateDelta:      candidate.PassRate - baseline.PassRate,
		FalsePositiveDelta: candidate.FalsePositives - baseline.FalsePositives,
		TokenDelta:         candidate.TotalTokens - baseline.TotalTokens,
	}
	if baseline.TotalTokens > 0 {
		cmp.TokenRatio = float64(candidate.TotalTokens) / float64(baseline.TotalTokens)
	}

	baseCases := make(map[string]CaseResult, len(baseline.Cases))
	for _, c := range baseline.Cases {
		baseCases[c.CaseID] = c
	}
	for _, c := range candidate.Cases {
		b, ok := baseCases[c.CaseID]
		if !ok {
			continue
		}
		switch {
		case !b.Passed && c.Passed:
			cmp.ImprovedCases = append(cmp.ImprovedCases, c.CaseID)
		case b.Passed && !c.Passed:
			cmp.RegressedCases = append(cmp.RegressedCases, c.CaseID)
		case b.Passed && c.Passed:
			cmp.UnchangedPass++
		default:
			cmp.UnchangedFail++
		}
	}
	sort.Strings(cmp.ImprovedCases)
	sort.Strings(cmp.RegressedCases)

	var failures []string
	if cmp.ScoreDelta+scoreEpsilon < policy.MinScoreDelta {
		failures = append(failures, fmt.Sprintf("score delta %.4f < min %.4f", cmp.ScoreDelta, policy.MinScoreDelta))
	}
	if cmp.PassRateDelta+scoreEpsilon < policy.MinPassRateDelta {
		failures = append(failures, fmt.Sprintf("pass rate delta %.4f < min %.4f", cmp.PassRateDelta, policy.MinPassRateDelta))
	}
	if policy.MaxRegressionCases >= 0 && len(cmp.RegressedCases) > policy.MaxRegressionCases {
		failures = append(failures, fmt.Sprintf("regressed cases %d > max %d (%s)", len(cmp.RegressedCases), policy.MaxRegressionCases, strings.Join(cmp.RegressedCases, ",")))
	}
	if policy.MaxFalsePositiveDelta >= 0 && cmp.FalsePositiveDelta > policy.MaxFalsePositiveDelta {
		failures = append(failures, fmt.Sprintf("false positives increased by %d > max %d", cmp.FalsePositiveDelta, policy.MaxFalsePositiveDelta))
	}
	if policy.MaxTokenRatio > 0 && baseline.TotalTokens > 0 && cmp.TokenRatio > policy.MaxTokenRatio+scoreEpsilon {
		failures = append(failures, fmt.Sprintf("token ratio %.3f > max %.3f", cmp.TokenRatio, policy.MaxTokenRatio))
	}
	if policy.RequireStrictImprovement {
		strictlyBetter := cmp.ScoreDelta > scoreEpsilon ||
			cmp.PassRateDelta > scoreEpsilon ||
			cmp.FalsePositiveDelta < 0 ||
			(policy.PreferLowerTokensOnTie && math.Abs(cmp.ScoreDelta) <= scoreEpsilon && math.Abs(cmp.PassRateDelta) <= scoreEpsilon && cmp.TokenDelta < 0)
		if !strictlyBetter {
			failures = append(failures, "candidate did not strictly improve over baseline")
		}
	}

	if len(failures) == 0 {
		cmp.Promoted = true
		cmp.Reasons = []string{fmt.Sprintf("passed gate (score %+.4f, pass_rate %+.4f, fp %+d, tokens %+d)", cmp.ScoreDelta, cmp.PassRateDelta, cmp.FalsePositiveDelta, cmp.TokenDelta)}
	} else {
		cmp.Promoted = false
		cmp.Reasons = failures
	}
	return cmp
}

// CompareCandidates runs baseline and all candidate variants on the same Case
// suite, filters survivors through GatePolicy, and selects the best winner.
func CompareCandidates(ctx context.Context, baseline Candidate, candidates []Candidate, cases []Case, opts BenchmarkOptions, policy GatePolicy) (TournamentResult, error) {
	baseReport, err := RunBenchmark(ctx, baseline, cases, opts)
	if err != nil {
		return TournamentResult{}, fmt.Errorf("baseline benchmark: %w", err)
	}
	out := TournamentResult{
		Baseline:    baseReport,
		Candidates:  make([]BenchmarkReport, 0, len(candidates)),
		Comparisons: make([]Comparison, 0, len(candidates)),
	}
	bestIdx := -1
	for i, cand := range candidates {
		rep, err := RunBenchmark(ctx, cand, cases, opts)
		if err != nil {
			return TournamentResult{}, fmt.Errorf("candidate %q benchmark: %w", cand.ID, err)
		}
		cmp := Compare(baseReport, rep, policy)
		out.Candidates = append(out.Candidates, rep)
		out.Comparisons = append(out.Comparisons, cmp)
		if !cmp.Promoted {
			continue
		}
		if bestIdx < 0 || betterCandidate(rep, out.Candidates[bestIdx]) {
			bestIdx = i
		}
	}
	if bestIdx >= 0 {
		winnerCand := candidates[bestIdx]
		winnerRep := out.Candidates[bestIdx]
		winnerCmp := out.Comparisons[bestIdx]
		out.BestCandidate = &winnerCand
		out.BestReport = &winnerRep
		out.BestComparison = &winnerCmp
	}
	return out, nil
}

func betterCandidate(a, b BenchmarkReport) bool {
	if math.Abs(a.WeightedScore-b.WeightedScore) > scoreEpsilon {
		return a.WeightedScore > b.WeightedScore
	}
	if math.Abs(a.PassRate-b.PassRate) > scoreEpsilon {
		return a.PassRate > b.PassRate
	}
	if a.FalsePositives != b.FalsePositives {
		return a.FalsePositives < b.FalsePositives
	}
	return a.TotalTokens < b.TotalTokens
}
