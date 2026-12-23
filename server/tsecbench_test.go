package server

import (
	"context"
	"encoding/json"
	"slices"
	"testing"

	"lansu/agent"
	"lansu/db"
)

func TestTsecbenchSubmissionIsBoundToCurrentTask(t *testing.T) {
	b := &tsecbenchBridge{}
	b.tasks.Store("17", "synthetic-owned-challenge")
	ctx := agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 17})
	if code, err := b.taskCode(ctx); err != nil || code != "synthetic-owned-challenge" {
		t.Fatalf("binding=%s error=%v", code, err)
	}
	for _, ctx := range []context.Context{context.Background(), agent.WithRunInfo(context.Background(), agent.RunInfo{TaskID: 18})} {
		if _, err := b.taskCode(ctx); err == nil {
			t.Fatal("unbound task could submit a flag")
		}
	}
	b.tasks.Delete("17")
	if _, err := b.taskCode(ctx); err == nil {
		t.Fatal("closed task retained submission authority")
	}
}

func TestTsecbenchTaskWorkersEnvValidation(t *testing.T) {
	t.Setenv("TSECBENCH_TASK_WORKERS", "")
	if n, err := tsecbenchTaskWorkers(); err != nil || n != 1 {
		t.Fatalf("default workers=%d err=%v, want 1", n, err)
	}
	t.Setenv("TSECBENCH_TASK_WORKERS", "3")
	if n, err := tsecbenchTaskWorkers(); err != nil || n != 3 {
		t.Fatalf("configured workers=%d err=%v, want 3", n, err)
	}
	for _, bad := range []string{"0", "-1", "51", "abc"} {
		t.Setenv("TSECBENCH_TASK_WORKERS", bad)
		if _, err := tsecbenchTaskWorkers(); err == nil {
			t.Fatalf("expected error for TSECBENCH_TASK_WORKERS=%q", bad)
		}
	}
}

func TestTsecbenchProfileTuningDefaultsUnlimitedAndOverrides(t *testing.T) {
	t.Setenv("TSECBENCH_CONTEXT_WINDOW_K", "")
	t.Setenv("TSECBENCH_MAX_TOKENS", "")
	t.Setenv("TSECBENCH_RATE_PER_SECOND", "")
	t.Setenv("TSECBENCH_RATE_PER_MINUTE", "")
	t.Setenv("TSECBENCH_REASONING_EFFORT", "")

	got, err := tsecbenchProfileTuningFromEnv()
	if err != nil {
		t.Fatalf("default tuning err=%v", err)
	}
	if got.ContextWindowK != 1000 || got.MaxTokens != 32768 || got.RatePerSecond != 0 || got.RatePerMinute != 0 || got.ReasoningEffort != "" {
		t.Fatalf("unexpected defaults (rate limits must default to 0/unlimited): %+v", got)
	}

	t.Setenv("TSECBENCH_CONTEXT_WINDOW_K", "200")
	t.Setenv("TSECBENCH_MAX_TOKENS", "16384")
	t.Setenv("TSECBENCH_RATE_PER_SECOND", "1.5")
	t.Setenv("TSECBENCH_RATE_PER_MINUTE", "20")
	t.Setenv("TSECBENCH_REASONING_EFFORT", "auto")
	got, err = tsecbenchProfileTuningFromEnv()
	if err != nil {
		t.Fatalf("override tuning err=%v", err)
	}
	if got.ContextWindowK != 200 || got.MaxTokens != 16384 || got.RatePerSecond != 1.5 || got.RatePerMinute != 20 || got.ReasoningEffort != "auto" {
		t.Fatalf("unexpected overrides: %+v", got)
	}

	t.Setenv("TSECBENCH_MAX_TOKENS", "-1")
	if _, err := tsecbenchProfileTuningFromEnv(); err == nil {
		t.Fatal("expected error for negative TSECBENCH_MAX_TOKENS")
	}
}

func TestSeedTsecbenchToolsUpgradesExistingBindings(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("isolated PostgreSQL DSN required (%v)", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Fatalf("open test db: %v", err)
	}
	defer pg.Close()
	defer pg.Exec(`DELETE FROM tools WHERE key IN ('tsecbench_submit_flag','tsecbench_get_progress')`)

	// Simulate an existing volume seeded with worker-only bindings before upgrade.
	if err := pg.UpsertToolForce("tsecbench_submit_flag", "old", json.RawMessage(`{}`), json.RawMessage(`["worker"]`)); err != nil {
		t.Fatalf("seed legacy submit tool: %v", err)
	}
	if err := pg.UpsertToolForce("tsecbench_get_progress", "old", json.RawMessage(`{}`), json.RawMessage(`["worker","planner"]`)); err != nil {
		t.Fatalf("seed legacy progress tool: %v", err)
	}

	b := &tsecbenchBridge{}
	if err := seedTsecbenchTools(pg, b.tools()); err != nil {
		t.Fatalf("seedTsecbenchTools: %v", err)
	}

	submitTool, err := pg.GetTool("tsecbench_submit_flag")
	if err != nil || submitTool == nil {
		t.Fatalf("GetTool submit: tool=%v err=%v", submitTool, err)
	}
	for _, role := range []string{"worker", "pentest", "execution_assistant"} {
		if !slices.Contains(submitTool.Agents, role) {
			t.Fatalf("tsecbench_submit_flag missing %q in %v", role, submitTool.Agents)
		}
	}

	progressTool, err := pg.GetTool("tsecbench_get_progress")
	if err != nil || progressTool == nil {
		t.Fatalf("GetTool progress: tool=%v err=%v", progressTool, err)
	}
	for _, role := range []string{"worker", "pentest", "execution_assistant", "planner", "mainagent", "auto", "claude_sdk"} {
		if !slices.Contains(progressTool.Agents, role) {
			t.Fatalf("tsecbench_get_progress missing %q in %v", role, progressTool.Agents)
		}
	}
}
