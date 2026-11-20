package server

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"lansu/agent"
	"lansu/db"
	"lansu/guard"
	"lansu/intercept"
	"xbai/config"
	"xbai/llm"
	"xbai/session"
)

func TestPlannerPurePlanningSkipsSandboxAndHostToolsAfterWorkerFact(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	task, err := s.m.CreateTaskWithOptions("pure planning fixture", "verify planner strips host tools after facts", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)

	// Record one worker-produced fact (distinct from state='origin').
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "observed homepage", "detail": "200 OK"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}

	var offered []string
	prov := retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		for _, spec := range req.Tools {
			offered = append(offered, spec.Name)
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("no new intent")}), "end_turn", llm.TokenUsage{}, nil
	}}
	pl := agent.NewPlanner(prov, "fixture-model", s.m.dir, nil, 200000, 2)
	pl.SetNonStreaming(func() bool { return true })

	// Configure an intentionally unavailable sandbox; pure planning must skip it.
	badSandbox := session.DefaultRuntimeOptions()
	badSandbox.Subagents = false
	badSandbox.Sandbox = config.SandboxConfig{
		Backend:        "docker",
		Worker:         filepath.Join(t.TempDir(), "missing-worker"),
		Image:          "unused-fixture",
		Network:        "none",
		MemoryMB:       256,
		TimeoutSeconds: 15,
	}
	ctx := session.WithRuntimeResolver(t.Context(), func(context.Context) (session.RuntimeOptions, error) {
		return badSandbox, nil
	})
	if _, _, err := pl.Plan(ctx, taskID, s.m.Assets(), task.Store, task.Goal, nil, nil); err != nil {
		t.Fatalf("pure planning round should skip unavailable sandbox, got error: %v", err)
	}
	for _, name := range offered {
		switch name {
		case "Bash", "Read", "Write", "Edit", "MultiEdit", "LS", "Glob", "Grep", "WebFetch":
			t.Fatalf("host tool %q should not be exposed to planner after worker facts exist", name)
		}
	}
}

func TestPlannerAndMainAgentEnforceGuardIntercept(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	task, err := s.m.CreateTaskWithOptions("guard wiring fixture", "verify planner and mainagent guard hooks", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = s.m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)

	// Add a worker fact so planner takes the pure-planning path (no sandbox needed in unit test).
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "initial fact"}, 0, "confirmed", "worker-1", nil); err != nil {
		t.Fatal(err)
	}

	ic := intercept.New(s.m.pg)
	priorTools, err := ic.GetEnabledTools()
	if err != nil {
		t.Fatal(err)
	}
	priorCfg := ic.GetJudgeConfig()
	t.Cleanup(func() {
		_ = ic.SetEnabledTools(priorTools)
		_ = ic.SetJudgeConfig(priorCfg)
		_, _ = s.m.pg.Exec(`DELETE FROM intercept_pending WHERE task_id=$1`, task.ID)
	})
	if err := ic.SetEnabledTools([]string{"list_facts"}); err != nil {
		t.Fatal(err)
	}
	if err := ic.SetJudgeConfig(intercept.JudgeConfig{Enabled: true, FailAction: "deny", AskTimeoutSeconds: 1, AskTimeoutAction: "deny"}); err != nil {
		t.Fatal(err)
	}
	var reviewCalls atomic.Int32
	ic.SetReviewer(func(context.Context, int64, string, intercept.ReviewInput) (intercept.Decision, error) {
		reviewCalls.Add(1)
		return intercept.Decision{Action: "deny", Message: "blocked by guard fixture", ProfileID: 1}, nil
	})
	g := guard.NewWithInterceptor(ic)
	ctx := intercept.WithTaskContext(t.Context(), task.ID, "guard-test", nil)

	makeToolCallingProvider := func(sawDenied *atomic.Bool) retestProvider {
		var turn atomic.Int32
		return retestProvider{complete: func(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
			if turn.Add(1) == 1 {
				return llm.FromContent(llm.RoleAssistant, []llm.Part{
					{Type: llm.BlockToolUse, ID: "call-1", Name: "list_facts", Input: json.RawMessage(`{}`)},
				}), "tool_use", llm.TokenUsage{}, nil
			}
			for _, msg := range req.Messages {
				if strings.Contains(msg.Text(), "blocked by guard fixture") {
					sawDenied.Store(true)
				}
			}
			return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("acknowledged denial")}), "end_turn", llm.TokenUsage{}, nil
		}}
	}

	var plannerDenied atomic.Bool
	pl := agent.NewPlanner(makeToolCallingProvider(&plannerDenied), "fixture", s.m.dir, nil, 200000, 3)
	pl.SetNonStreaming(func() bool { return true })
	pl.SetGuard(g)
	if _, _, err := pl.Plan(ctx, taskID, s.m.Assets(), task.Store, task.Goal, nil, nil); err != nil {
		t.Fatalf("planner run failed: %v", err)
	}
	if !plannerDenied.Load() {
		t.Fatal("planner bypassed guard hook; denial reason never reached model")
	}

	var mainDenied atomic.Bool
	main := agent.NewMainAgent(makeToolCallingProvider(&mainDenied), "fixture", s.m.dir, nil, 200000, 3)
	main.SetNonStreaming(func() bool { return true })
	main.SetGuard(g)
	if _, err := main.Chat(ctx, taskID, 0, s.m.Assets(), task.Store, task.Goal, "check facts", nil, nil, nil, nil, nil); err != nil {
		t.Fatalf("mainagent chat failed: %v", err)
	}
	if !mainDenied.Load() {
		t.Fatal("mainagent bypassed guard hook; denial reason never reached model")
	}
	if reviewCalls.Load() < 2 {
		t.Fatalf("expected guard reviewer to be invoked for both planner and mainagent, got %d calls", reviewCalls.Load())
	}
}
