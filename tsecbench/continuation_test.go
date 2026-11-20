package tsecbench

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

type unansweredAgent struct {
	p         *platformFixture
	client    *Client
	starts    int
	continues int
	submitOn  int
	budgets   []time.Duration
	cancel    context.CancelFunc
}

func (a *unansweredAgent) Start(context.Context, Challenge, time.Duration) (string, error) {
	a.starts++
	return "local-synthetic-0", nil // Intentionally stop without submitting an answer.
}
func (a *unansweredAgent) Stopped(context.Context, string) (bool, error) { return true, nil }
func (a *unansweredAgent) Stop(_ context.Context, id string) error {
	a.p.mu.Lock()
	defer a.p.mu.Unlock()
	a.p.events = append(a.p.events, "stop:"+strings.TrimPrefix(id, "local-"))
	return nil
}
func (a *unansweredAgent) Continue(ctx context.Context, id string, c Challenge, remaining time.Duration) (string, error) {
	if id != "local-synthetic-0" || c.Code != "synthetic-0" || remaining <= 0 {
		return "", errors.New("lost continuation identity or budget")
	}
	a.p.mu.Lock()
	closed := a.p.closes[c.Code]
	a.p.mu.Unlock()
	if closed != 0 {
		return "", errors.New("target was closed before its unanswered task resumed")
	}
	a.continues++
	a.budgets = append(a.budgets, remaining)
	if a.cancel != nil {
		a.cancel()
		return "", ctx.Err()
	}
	if a.submitOn > 0 && a.continues == a.submitOn {
		for i := c.CorrectFlags; i < c.FlagCount; i++ {
			if _, err := a.client.Submit(ctx, c.Code, "synthetic-evidence-continuation"); err != nil {
				return "", err
			}
		}
	}
	return id, nil
}

func TestUnansweredAgentContinuesUntilPlatformAcceptsAllAnswers(t *testing.T) {
	p, client := newPlatform(t, 1, 2)
	a := &unansweredAgent{p: p, client: client, submitOn: 2}
	cfg := testConfig(t)
	runner := Runner{Client: client, Agent: a, Config: cfg, Logf: t.Logf}
	if err := runner.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	if runner.summary.State != "completed" || runner.summary.Completed != 1 || a.starts != 1 || a.continues != 2 || p.starts["synthetic-0"] != 1 || p.closes["synthetic-0"] != 1 {
		t.Fatalf("unanswered run ended instead of resuming: %+v, starts=%d continues=%d", runner.summary, a.starts, a.continues)
	}
	body, err := os.ReadFile(cfg.SummaryPath)
	if err != nil {
		t.Fatal(err)
	}
	var saved Summary
	if err := json.Unmarshal(body, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Results[0].AgentRuns != 3 || saved.Results[0].CorrectFlags != 2 || saved.Results[0].LastStopReason == "" {
		t.Fatalf("continuation evidence was not recorded: %+v", saved)
	}
	if len(a.budgets) != 2 || a.budgets[1] >= a.budgets[0] {
		t.Fatal("continuation incorrectly reset the challenge time budget")
	}
}

func TestUnansweredContinuationHonorsGlobalDeadlineAndCancellation(t *testing.T) {
	for _, cancelRun := range []bool{false, true} {
		p, client := newPlatform(t, 1, 1)
		cfg := testConfig(t)
		cfg.Duration = 30 * time.Millisecond
		a := &unansweredAgent{p: p, client: client}
		ctx, cancel := context.WithCancel(context.Background())
		if cancelRun {
			a.cancel = cancel
		}
		runner := Runner{Client: client, Agent: a, Config: cfg, Logf: t.Logf}
		err := runner.Run(ctx)
		cancel()
		want := "time_limit"
		if cancelRun {
			want = "interrupted"
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("cancellation lost: %v", err)
			}
		} else if err != nil {
			t.Fatal(err)
		}
		if runner.summary.State != want || runner.summary.Completed != 0 || p.starts["synthetic-0"] != 1 || p.closes["synthetic-0"] != 1 {
			t.Fatalf("unanswered continuation ignored termination: %+v", runner.summary)
		}
	}
}

func TestExplicitContinuationLimitReportsFailureWithoutClaimingAnAnswer(t *testing.T) {
	p, client := newPlatform(t, 1, 1)
	a := &unansweredAgent{p: p, client: client}
	cfg := testConfig(t)
	cfg.MaxAgentRestarts = 1
	runner := Runner{Client: client, Agent: a, Config: cfg, Logf: t.Logf}
	if err := runner.Run(context.Background()); err == nil || runner.summary.State != "failed" || runner.summary.Completed != 0 || a.continues != 1 {
		t.Fatalf("explicitly blocked continuation was reported as completion: %+v err=%v", runner.summary, err)
	}
	if runner.results["synthetic-0"].State != "blocked" {
		t.Fatal("cleanup erased the actual stop reason")
	}
}

func TestChallengeBudgetFollowsConfiguredRunUnlessExplicitlyOverridden(t *testing.T) {
	t.Setenv("BENCHMARK_BASE_URL", "http://127.0.0.1:12345")
	t.Setenv("BENCHMARK_TOKEN", "synthetic")
	t.Setenv("TSECBENCH_MAX_SECONDS", "6900")
	t.Setenv("TSECBENCH_CHALLENGE_SECONDS", "")
	t.Setenv("TSECBENCH_AGENT_RESTARTS", "0")
	cfg, err := ConfigFromEnv(t.TempDir())
	if err != nil || cfg.Duration != 6900*time.Second || cfg.ChallengeTimeout != cfg.Duration || cfg.MaxAgentRestarts != 0 {
		t.Fatalf("unexpected hidden short budget: %+v err=%v", cfg, err)
	}
	t.Setenv("TSECBENCH_CHALLENGE_SECONDS", "1200")
	cfg, err = ConfigFromEnv(t.TempDir())
	if err != nil || cfg.ChallengeTimeout != 20*time.Minute {
		t.Fatal("explicit per-challenge limit was not respected")
	}
}
