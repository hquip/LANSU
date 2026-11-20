package tsecbench

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	BaseURL, Token, VPNURL, SummaryPath                    string
	Parallel                                               int
	MaxAgentRestarts                                       int
	Duration, ChallengeTimeout, StartTimeout, PollInterval time.Duration
}

func ConfigFromEnv(dataDir string) (Config, error) {
	c := Config{BaseURL: os.Getenv("BENCHMARK_BASE_URL"), Token: os.Getenv("BENCHMARK_TOKEN"), VPNURL: "http://10.0.100.58",
		Parallel: 3, Duration: 8 * time.Hour, StartTimeout: 2 * time.Minute, PollInterval: 5 * time.Second,
		SummaryPath: filepath.Join(dataDir, "tsecbench-summary.json")}
	if v := strings.TrimSpace(os.Getenv("TSECBENCH_VPN_CHECK_URL")); v != "" {
		c.VPNURL = v
	}
	if value := os.Getenv("TSECBENCH_AGENT_RESTARTS"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 0 || n > 1000 {
			return c, errors.New("TSECBENCH_AGENT_RESTARTS must be 0..1000 (0 follows the time budget)")
		}
		c.MaxAgentRestarts = n
	}
	for _, item := range []struct {
		key      string
		dst      *time.Duration
		min, max int
	}{
		{"TSECBENCH_MAX_SECONDS", &c.Duration, 1, 86400},
		{"TSECBENCH_CHALLENGE_SECONDS", &c.ChallengeTimeout, 1, 28800},
		{"TSECBENCH_START_SECONDS", &c.StartTimeout, 1, 600},
		{"TSECBENCH_POLL_SECONDS", &c.PollInterval, 1, 60},
	} {
		if value := os.Getenv(item.key); value != "" {
			n, err := strconv.Atoi(value)
			if err != nil || n < item.min || n > item.max {
				return c, fmt.Errorf("%s must be %d..%d", item.key, item.min, item.max)
			}
			*item.dst = time.Duration(n) * time.Second
		}
	}
	if os.Getenv("TSECBENCH_CHALLENGE_SECONDS") == "" {
		// An omitted per-challenge limit follows the configured run budget.
		c.ChallengeTimeout = c.Duration
	}
	if value := os.Getenv("TSECBENCH_PARALLEL"); value != "" {
		n, err := strconv.Atoi(value)
		if err != nil || n < 1 || n > 3 {
			return c, errors.New("TSECBENCH_PARALLEL must be 1..3")
		}
		c.Parallel = n
	}
	if _, err := NewClient(c.BaseURL, c.Token, nil); err != nil {
		return c, err
	}
	return c, nil
}
