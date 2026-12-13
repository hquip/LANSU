package harness

import (
	"context"
	"strings"
	"testing"

	"xbai/scope"
)

func newSearchSpinRunner(t *testing.T) *Runner {
	t.Helper()
	reg := NewRegistry()
	reg.Register(&testLazyTool{name: "mcp__browser__open", desc: "Open a URL in browser"})
	r := &Runner{Tools: reg, DeferredToolNames: []string{"mcp__browser__open"}}
	if err := r.installDeferredTools(); err != nil {
		t.Fatal(err)
	}
	return r
}

func search(t *testing.T, r *Runner, query string) string {
	t.Helper()
	tl, _ := r.Tools.Get(searchExtraTools)
	out, err := tl.Call(context.Background(), `{"query":"`+query+`"}`, scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestDeferredSearchReplaysDuplicateQueryThenStopsLoss(t *testing.T) {
	r := newSearchSpinRunner(t)
	if out := search(t, r, "browser"); !strings.Contains(out, "mcp__browser__open") {
		t.Fatalf("unexpected first search output: %s", out)
	}
	out := search(t, r, "browser")
	if !strings.Contains(out, "duplicate search") {
		t.Fatalf("expected duplicate replay, got %s", out)
	}
	// Normalization folds word order and case into the same query.
	if out := search(t, r, "BROWSER"); !strings.Contains(out, "stop-loss") {
		t.Fatalf("expected repeat stop-loss, got %s", out)
	}
}

func TestDeferredSearchStopsAfterConsecutiveEmptyResults(t *testing.T) {
	r := newSearchSpinRunner(t)
	for i := 0; i < deferredSearchEmptyStreakCap; i++ {
		if out := search(t, r, "nmap"+strings.Repeat("x", i)); !strings.Contains(out, "No matching deferred tools") {
			t.Fatalf("expected empty result, got %s", out)
		}
	}
	if out := search(t, r, "sqlmap"); !strings.Contains(out, "stop-loss") {
		t.Fatalf("expected empty-streak stop-loss, got %s", out)
	}
}

func TestDeferredSearchTotalCapAndReset(t *testing.T) {
	r := newSearchSpinRunner(t)
	r.MaxDeferredSearches = 3
	for i := 0; i < 3; i++ {
		if out := search(t, r, "browser"+strings.Repeat("y", i)); strings.Contains(out, "stop-loss") {
			t.Fatalf("search %d stopped too early: %s", i, out)
		}
	}
	out := search(t, r, "browser-last")
	if !strings.Contains(out, "stop-loss") || !strings.Contains(out, "limit 3") {
		t.Fatalf("expected total-cap stop-loss, got %s", out)
	}
	r.resetDeferredSearchSpin()
	if out := search(t, r, "browser-fresh"); strings.Contains(out, "stop-loss") {
		t.Fatalf("stop-loss leaked across runs: %s", out)
	}
}
