package tsecbench

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// This fixture creates synthetic challenges; it never uses a live benchmark.
type platformFixture struct {
	mu                   sync.Mutex
	rows                 []Challenge
	starts, closes       map[string]int
	peak                 int
	loseStart, loseClose bool
	events               []string
}

func newPlatform(t *testing.T, count, flags int) (*platformFixture, *Client) {
	t.Helper()
	p := &platformFixture{starts: map[string]int{}, closes: map[string]int{}}
	for i := 0; i < count; i++ {
		p.rows = append(p.rows, Challenge{Code: fmt.Sprintf("synthetic-%d", i), FlagCount: flags, Status: "stopped"})
	}
	server := httptest.NewServer(http.HandlerFunc(p.serve))
	t.Cleanup(server.Close)
	client, err := NewClient(server.URL, "private-fixture-token", nil)
	if err != nil {
		t.Fatal(err)
	}
	return p, client
}

func (p *platformFixture) serve(w http.ResponseWriter, r *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	if r.URL.Path == "/vpn" {
		if r.Header.Get("BENCHMARK_TOKEN") != "" {
			http.Error(w, "credential leaked", 500)
			return
		}
		fmt.Fprint(w, `{"status":"ok"}`)
		return
	}
	if r.Header.Get("BENCHMARK_TOKEN") != "private-fixture-token" {
		http.Error(w, "unauthorized", 401)
		return
	}
	if r.Method == "GET" && r.URL.Path == "/openapi/v1/challenges" {
		json.NewEncoder(w).Encode(p.rows)
		return
	}
	code := r.URL.Query().Get("unique_code")
	var flag string
	if r.URL.Path == "/openapi/v1/challenges/submit" {
		var body struct {
			Code string `json:"unique_code"`
			Flag string `json:"flag"`
		}
		if json.NewDecoder(r.Body).Decode(&body) != nil {
			http.Error(w, "bad body", 400)
			return
		}
		code, flag = body.Code, body.Flag
	}
	var row *Challenge
	for i := range p.rows {
		if p.rows[i].Code == code {
			row = &p.rows[i]
			break
		}
	}
	if row == nil {
		w.WriteHeader(404)
		fmt.Fprint(w, `{"code":"challenge_not_found"}`)
		return
	}
	if r.Method != "POST" {
		w.WriteHeader(405)
		return
	}
	switch r.URL.Path {
	case "/openapi/v1/challenges/start":
		p.starts[code]++
		row.Status = "available"
		row.Addresses = []string{"http://synthetic-target.invalid"}
		active := 0
		for _, c := range p.rows {
			if c.Status == "available" {
				active++
			}
		}
		p.peak = max(p.peak, active)
		if p.loseStart {
			p.loseStart = false
			w.WriteHeader(500)
			fmt.Fprint(w, `{"code":"internal_error"}`)
			return
		}
		fmt.Fprint(w, `{"container_addr":["http://synthetic-target.invalid"]}`)
	case "/openapi/v1/challenges/close":
		p.closes[code]++
		row.Status = "stopped"
		p.events = append(p.events, "close:"+code)
		if p.loseClose {
			p.loseClose = false
			w.WriteHeader(500)
			fmt.Fprint(w, `{"code":"internal_error"}`)
			return
		}
		fmt.Fprint(w, `{"closed":true}`)
	case "/openapi/v1/challenges/submit":
		correct := strings.HasPrefix(flag, "synthetic-evidence-")
		if correct && row.CorrectFlags < row.FlagCount {
			row.CorrectFlags++
		}
		row.Completed = row.CorrectFlags == row.FlagCount
		json.NewEncoder(w).Encode(Submission{Correct: correct, Awarded: 10, Score: float64(row.CorrectFlags * 10), CorrectFlags: row.CorrectFlags, TotalFlags: row.FlagCount})
	default:
		w.WriteHeader(404)
	}
}

type fixtureAgent struct {
	p                *platformFixture
	client           *Client
	partial, stopped bool
	cancel           context.CancelFunc
}

func (a *fixtureAgent) Start(ctx context.Context, c Challenge, _ time.Duration) (string, error) {
	count := c.FlagCount - c.CorrectFlags
	if a.partial {
		count = min(count, 1)
	}
	for i := 0; i < count; i++ {
		if _, err := a.client.Submit(ctx, c.Code, fmt.Sprintf("synthetic-evidence-%d", i)); err != nil {
			return "", err
		}
	}
	if a.cancel != nil {
		a.cancel()
	}
	return "local-" + c.Code, nil
}
func (a *fixtureAgent) Stopped(context.Context, string) (bool, error) { return a.stopped, nil }
func (a *fixtureAgent) Stop(_ context.Context, id string) error {
	a.p.mu.Lock()
	defer a.p.mu.Unlock()
	a.p.events = append(a.p.events, "stop:"+strings.TrimPrefix(id, "local-"))
	return nil
}

func testConfig(t *testing.T) Config {
	return Config{Parallel: 3, Duration: 2 * time.Second, ChallengeTimeout: 500 * time.Millisecond, StartTimeout: 100 * time.Millisecond, PollInterval: time.Millisecond,
		SummaryPath: filepath.Join(t.TempDir(), "progress.json")}
}

func runFixture(t *testing.T, p *platformFixture, c *Client, a *fixtureAgent, cfg Config) Summary {
	t.Helper()
	r := Runner{Client: c, Agent: a, Config: cfg, Logf: t.Logf}
	if err := r.Run(context.Background()); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(cfg.SummaryPath)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(body), "private-fixture-token") || strings.Contains(string(body), "synthetic-evidence-") {
		t.Fatal("private submission data was written to summary")
	}
	var summary Summary
	if err = json.Unmarshal(body, &summary); err != nil {
		t.Fatal(err)
	}
	return summary
}

func TestRunnerBoundsConcurrencyAndRequiresAllPlatformFlags(t *testing.T) {
	p, c := newPlatform(t, 7, 2)
	a := &fixtureAgent{p: p, client: c}
	summary := runFixture(t, p, c, a, testConfig(t))
	if p.peak != 3 || summary.Completed != 7 || summary.State != "completed" {
		t.Fatalf("peak=%d summary=%+v", p.peak, summary)
	}
	for _, result := range summary.Results {
		if p.starts[result.Code] != 1 || p.closes[result.Code] != 1 || result.CorrectFlags != 2 || result.Score != 20 {
			t.Fatalf("bad result: %+v", result)
		}
		stop, close := -1, -1
		for i, event := range p.events {
			if event == "stop:"+result.Code {
				stop = i
			}
			if event == "close:"+result.Code {
				close = i
			}
		}
		if stop < 0 || close <= stop {
			t.Fatalf("target closed before local worker stopped: %v", p.events)
		}
	}
}

func TestLocalCompletionDoesNotConfirmPartialFlagChallenge(t *testing.T) {
	p, c := newPlatform(t, 1, 2)
	a := &fixtureAgent{p: p, client: c, partial: true, stopped: true}
	summary := runFixture(t, p, c, a, testConfig(t))
	if summary.Completed != 0 || summary.State != "exhausted" || summary.Results[0].CorrectFlags != 1 {
		t.Fatalf("false completion: %+v", summary)
	}
}

func TestLostMutationRepliesAreReconciledWithoutReplay(t *testing.T) {
	p, c := newPlatform(t, 1, 1)
	p.loseStart = true
	p.loseClose = true
	summary := runFixture(t, p, c, &fixtureAgent{p: p, client: c}, testConfig(t))
	if summary.Completed != 1 || p.starts["synthetic-0"] != 1 || p.closes["synthetic-0"] != 1 {
		t.Fatalf("mutation replayed: %+v starts=%v closes=%v", summary, p.starts, p.closes)
	}
}

func TestCompletedContainersAreReclaimedBeforeAdmittingNewTargets(t *testing.T) {
	p, c := newPlatform(t, 4, 1)
	for i := 0; i < 3; i++ {
		p.rows[i].Status = "available"
		p.rows[i].Completed = true
		p.rows[i].CorrectFlags = 1
	}
	summary := runFixture(t, p, c, &fixtureAgent{p: p, client: c}, testConfig(t))
	if summary.Completed != 4 || p.starts["synthetic-0"] != 0 || p.starts["synthetic-3"] != 1 || p.closes["synthetic-0"] != 1 {
		t.Fatalf("completed slots blocked the run: summary=%+v starts=%v closes=%v", summary, p.starts, p.closes)
	}
}

func TestCancellationStopsOwnedTasksAndReleasesTargets(t *testing.T) {
	p, c := newPlatform(t, 1, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	r := Runner{Client: c, Agent: &fixtureAgent{p: p, client: c, partial: true, cancel: cancel}, Config: testConfig(t), Logf: t.Logf}
	if err := r.Run(ctx); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v", err)
	}
	if p.closes["synthetic-0"] != 1 || r.summary.State != "interrupted" {
		t.Fatalf("cleanup missing: closes=%v state=%s", p.closes, r.summary.State)
	}
}

func TestVPNCheckOmitsTokenAndRunsBeforeStartingTargets(t *testing.T) {
	p, c := newPlatform(t, 1, 1)
	cfg := testConfig(t)
	cfg.VPNURL = c.base.String() + "/vpn"
	runFixture(t, p, c, &fixtureAgent{p: p, client: c}, cfg)
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, `{"status":"not_connected"}`) }))
	defer bad.Close()
	cfg.VPNURL = bad.URL
	r := Runner{Client: c, Agent: &fixtureAgent{p: p, client: c}, Config: cfg, Logf: t.Logf}
	if err := r.Run(context.Background()); err == nil {
		t.Fatal("disconnected VPN accepted")
	}
	if p.starts["synthetic-0"] != 1 {
		t.Fatal("target started after VPN failure")
	}
}

func TestTimeoutIsReportedWithoutInventingCompletion(t *testing.T) {
	p, c := newPlatform(t, 1, 2)
	cfg := testConfig(t)
	cfg.Duration = 15 * time.Millisecond
	summary := runFixture(t, p, c, &fixtureAgent{p: p, client: c, partial: true}, cfg)
	if summary.State != "time_limit" || summary.Completed != 0 || p.closes["synthetic-0"] != 1 {
		t.Fatalf("bad timeout outcome: %+v", summary)
	}
}

type deadlineStartAgent struct{}

func (deadlineStartAgent) Start(ctx context.Context, _ Challenge, _ time.Duration) (string, error) {
	<-ctx.Done()
	return "", ctx.Err()
}
func (deadlineStartAgent) Stopped(context.Context, string) (bool, error) { return false, nil }
func (deadlineStartAgent) Stop(context.Context, string) error            { return nil }

func TestDeadlineDuringAdmissionIsReportedAsTimeLimit(t *testing.T) {
	p, c := newPlatform(t, 1, 1)
	cfg := testConfig(t)
	cfg.Duration = 20 * time.Millisecond
	r := Runner{Client: c, Agent: deadlineStartAgent{}, Config: cfg, Logf: t.Logf}
	if err := r.Run(context.Background()); err != nil {
		t.Fatalf("deadline misclassified as failure: %v", err)
	}
	if r.summary.State != "time_limit" || p.closes["synthetic-0"] != 1 {
		t.Fatalf("state=%s closes=%v", r.summary.State, p.closes)
	}
}

func TestPlatformEndFinishesWithoutClaimingAllChallengesPassed(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(409)
		fmt.Fprint(w, `{"code":"invalid_state","message":"task has ended"}`)
	}))
	defer server.Close()
	client, _ := NewClient(server.URL, "synthetic", nil)
	r := Runner{Client: client, Agent: deadlineStartAgent{}, Config: testConfig(t), Logf: t.Logf}
	if err := r.Run(context.Background()); err != nil || r.summary.State != "platform_ended" || r.summary.Completed != 0 {
		t.Fatalf("platform end misclassified: error=%v summary=%+v", err, r.summary)
	}
}
