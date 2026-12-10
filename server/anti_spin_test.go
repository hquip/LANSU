package server

import (
	"context"
	"strings"
	"testing"

	"lansu/agent"
	"xbai/hook"
	"xbai/llm"
)

func TestControllerWaitToolSchemaAllows120Seconds(t *testing.T) {
	s := newHarness2TestServer(t)
	toInt := func(v any) int {
		switch n := v.(type) {
		case int:
			return n
		case int64:
			return int(n)
		case float64:
			return int(n)
		default:
			return -1
		}
	}
	check := func(name string, wantMax int, wantDefault int) {
		t.Helper()
		var found bool
		allTools := append(append(s.managedTaskTools(), s.delegationTools()...), s.executorAnalysisTools()...)
		allTools = append(allTools, s.executorAnalysisBatchTool())
		allTools = append(allTools, s.taskWorkflowTools()...)
		for _, tl := range allTools {
			if tl.Spec().Name != name {
				continue
			}
			found = true
			props, _ := tl.Spec().Parameters["properties"].(map[string]any)
			ws, _ := props["wait_seconds"].(map[string]any)
			if gotMax := toInt(ws["maximum"]); gotMax != wantMax {
				t.Fatalf("%s wait_seconds.maximum = %v (%T), want %d", name, ws["maximum"], ws["maximum"], wantMax)
			}
			if wantDefault > 0 {
				if gotDef := toInt(ws["default"]); gotDef != wantDefault {
					t.Fatalf("%s wait_seconds.default = %v (%T), want %d", name, ws["default"], ws["default"], wantDefault)
				}
			}
			break
		}
		if !found {
			t.Fatalf("tool %q not found", name)
		}
	}
	check("wait_agent_updates", 120, 90)
	check("wait_agent_result", 120, 60)
	check("get_agent_task", 120, 0)
	check("get_task_analysis_result", 120, 0)
	check("get_task_analysis_results", 120, 60)
	check("get_agent_task_step", 120, 0)
	check("get_requested_task_step", 120, 0)
}

func TestExoLocalReadToolsBypassScoutStepBudget(t *testing.T) {
	s := newHarness2TestServer(t)
	if _, err := s.saveContextAssemblyPolicy(ContextAssemblyPolicy{
		ScoutStepBudget:       4,
		DeepVerifyStepBudget:  6,
		MaxBodyPreviewBytes:   2048,
		ColdGraphHotFactLimit: 48,
	}); err != nil {
		t.Fatalf("saveContextAssemblyPolicy: %v", err)
	}

	exoHooks, _ := s.buildExoRuntimeHooks(agent.RunInfo{TaskID: 99, IntentID: 777}, "pentest")

	// Calling local passive/graph/file tools 10 times must never consume ScoutStepBudget.
	localTools := []string{"traffic_search", "traffic_get", "read_nodes", "orchestration_state", "Read", "Grep", "Glob", "LS", "list_assets", "kb_search"}
	for _, name := range localTools {
		if blocked, reason := exoHooks.BeforeToolCall(context.Background(), llm.ToolCall{Name: name}); blocked {
			t.Fatalf("local read tool %s unexpectedly blocked: %s", name, reason)
		}
		exoHooks.AfterToolCall(context.Background(), llm.ToolCall{Name: name}, "normal local output")
	}

	// All 4 active scout probe calls must still be available.
	for i := 0; i < 4; i++ {
		if blocked, reason := exoHooks.BeforeToolCall(context.Background(), llm.ToolCall{Name: "batch_probe"}); blocked {
			t.Fatalf("active probe %d should still have full scout budget, got blocked: %s", i+1, reason)
		}
		exoHooks.AfterToolCall(context.Background(), llm.ToolCall{Name: "batch_probe"}, "HTTP/1.1 200 OK")
	}

	// 5th active probe hits cap, while traffic_search & read_nodes remain unblocked!
	if blocked, reason := exoHooks.BeforeToolCall(context.Background(), llm.ToolCall{Name: "batch_probe"}); !blocked || !strings.Contains(reason, "Hyperagents 算力配额硬熔断") {
		t.Fatalf("expected 5th active probe to hit scout cap, got blocked=%v reason=%q", blocked, reason)
	}
	for _, name := range []string{"traffic_search", "traffic_get", "read_nodes", "orchestration_state", "Read"} {
		if blocked, reason := exoHooks.BeforeToolCall(context.Background(), llm.ToolCall{Name: name}); blocked {
			t.Fatalf("local tool %s must remain unblocked after scout cap, got: %s", name, reason)
		}
	}
}

func TestHarness2PostToolHintRespectsSettlementAndCapsStopNudge(t *testing.T) {
	s := newHarness2TestServer(t)
	plugins, err := s.listHarness2Plugins("", "worker")
	if err != nil || len(plugins) == 0 {
		t.Fatalf("listHarness2Plugins: %v (len=%d)", err, len(plugins))
	}

	// Case 1: Model settles with record_fact after 3 failures -> Stop must NOT drag it back.
	h1, _ := s.compileHarness2PluginList(plugins, "generic api app", false)
	for i := 0; i < 3; i++ {
		h1.AfterToolCall(context.Background(), llm.ToolCall{Name: "send_http_request"}, "error: connection refused")
	}
	h1.AfterToolCall(context.Background(), llm.ToolCall{Name: "record_fact"}, "fact recorded: 101")
	if dec := h1.Stop(context.Background(), hook.StopRequest{Final: "已记录阻塞结论"}); dec.Continue {
		t.Fatalf("Stop should not force continuation after model already recorded fact, got %+v", dec)
	}

	// Case 2: Repeated 3-failure streaks only trigger Stop nudge ONCE per session.
	h2, _ := s.compileHarness2PluginList(plugins, "generic api app", false)
	for i := 0; i < 3; i++ {
		h2.AfterToolCall(context.Background(), llm.ToolCall{Name: "send_http_request"}, "error: timeout")
	}
	if dec := h2.Stop(context.Background(), hook.StopRequest{}); !dec.Continue {
		t.Fatalf("first Stop nudge after 3 failures should fire, got %+v", dec)
	}
	for i := 0; i < 3; i++ {
		h2.AfterToolCall(context.Background(), llm.ToolCall{Name: "send_http_request"}, "error: timeout")
	}
	if dec := h2.Stop(context.Background(), hook.StopRequest{}); dec.Continue {
		t.Fatalf("second Stop nudge in same session must be suppressed to avoid looping, got %+v", dec)
	}
}

func TestProgressGuardSubstantiveStallCatchesFactOnlySpin(t *testing.T) {
	g := &progressGuard{}
	base := progressSample{distinctFacts: 1, attackSurface: 2, surfaceKnown: true}
	limit := base.noProgressLimit()
	g.observeSample(base, limit) // round 0 establishes baseline (substantiveMisses = 0 because attackSurface 2 > 0)

	// Simulate 18 consecutive rounds where only distinctFacts grows by +1 each round
	// while attackSurface and findings remain completely flat.
	for i := 1; i < plannerSubstantiveStallSmall; i++ {
		s := progressSample{distinctFacts: 1 + i, attackSurface: 2, surfaceKnown: true}
		if g.observeSample(s, limit) {
			t.Fatalf("short no-progress breaker should not trip while facts grow (round %d)", i)
		}
		if stalled, _ := g.substantiveStalled(s); stalled {
			t.Fatalf("substantive stall tripped early at round %d (want %d)", i, plannerSubstantiveStallSmall)
		}
	}
	final := progressSample{distinctFacts: 1 + plannerSubstantiveStallSmall, attackSurface: 2, surfaceKnown: true}
	g.observeSample(final, limit)
	if stalled, hardLimit := g.substantiveStalled(final); !stalled || hardLimit != plannerSubstantiveStallSmall {
		t.Fatalf("expected substantive stall trip at round %d, got stalled=%v limit=%d misses=%d",
			plannerSubstantiveStallSmall, stalled, hardLimit, g.substantiveMisses)
	}

	// Expanding attack surface or landing a new finding resets substantiveMisses.
	expanded := progressSample{distinctFacts: final.distinctFacts, attackSurface: 3, surfaceKnown: true}
	g.observeSample(expanded, limit)
	if stalled, _ := g.substantiveStalled(expanded); stalled || g.substantiveMisses != 0 {
		t.Fatalf("attack surface expansion must reset substantiveMisses, got %d", g.substantiveMisses)
	}
}
