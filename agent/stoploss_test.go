package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"xbai/llm"
)

func TestSpinGuardBlocksIdenticalRepeatedProbeArguments(t *testing.T) {
	g := newSpinGuard(SpinGuardOptions{})
	call := llm.ToolCall{ID: "c1", Name: "batch_probe", Arguments: `{"base_url":"https://t.example.com/api?id={{payload}}","payloads":["1"]}`}
	for i := 0; i < defaultRepeatCallLimit; i++ {
		if blocked, reason := g.beforeToolCall(call); blocked {
			t.Fatalf("call %d blocked too early: %s", i+1, reason)
		}
		g.afterToolCall(call, `{"outliers_count":1}`)
	}
	blocked, reason := g.beforeToolCall(call)
	if !blocked || !strings.Contains(reason, "参数重复") {
		t.Fatalf("expected repeat stop-loss, got blocked=%v reason=%s", blocked, reason)
	}
}

func TestSpinGuardCapsProbesPerTargetAndAllowsPivot(t *testing.T) {
	g := newSpinGuard(SpinGuardOptions{TargetProbeBudget: 3})
	for i := 0; i < 3; i++ {
		call := llm.ToolCall{ID: fmt.Sprintf("c%d", i), Name: "batch_probe", Arguments: fmt.Sprintf(`{"base_url":"https://stuck.example.com/%d"}`, i)}
		if blocked, reason := g.beforeToolCall(call); blocked {
			t.Fatalf("probe %d blocked before budget: %s", i, reason)
		}
		g.afterToolCall(call, `{"outliers_count":1}`)
	}
	blocked, reason := g.beforeToolCall(llm.ToolCall{ID: "over", Name: "batch_probe", Arguments: `{"base_url":"https://stuck.example.com/next"}`})
	if !blocked || !strings.Contains(reason, "探测预算耗尽") {
		t.Fatalf("expected per-target budget stop-loss, got blocked=%v reason=%s", blocked, reason)
	}
	// Another authorized asset keeps its own budget.
	if blocked, reason := g.beforeToolCall(llm.ToolCall{ID: "other", Name: "batch_probe", Arguments: `{"base_url":"https://other.example.com/a"}`}); blocked {
		t.Fatalf("pivot to another target wrongly blocked: %s", reason)
	}
	// Settlement / recording tools stay available after the stop-loss fired.
	for _, name := range []string{"record_fact", "record_reflection", "save_investigation_progress", "report_finding"} {
		if blocked, reason := g.beforeToolCall(llm.ToolCall{Name: name, Arguments: `{"url":"https://stuck.example.com/x"}`}); blocked {
			t.Fatalf("settlement tool %s blocked: %s", name, reason)
		}
	}
}

func TestSpinGuardStopsBlindResourceGuessingStreak(t *testing.T) {
	g := newSpinGuard(SpinGuardOptions{BlindMissStreak: 3})
	miss := `{"mode":"matrix","total":20,"outliers_count":0,"suppressed_normal_count":20}`
	for i := 0; i < 3; i++ {
		call := llm.ToolCall{ID: fmt.Sprintf("m%d", i), Name: "batch_probe", Arguments: fmt.Sprintf(`{"base_url":"https://guess.example.com/%d"}`, i)}
		if blocked, reason := g.beforeToolCall(call); blocked {
			t.Fatalf("miss %d blocked too early: %s", i, reason)
		}
		g.afterToolCall(call, miss)
	}
	blocked, reason := g.beforeToolCall(llm.ToolCall{ID: "m9", Name: "batch_probe", Arguments: `{"base_url":"https://guess.example.com/9"}`})
	if !blocked || !strings.Contains(reason, "连续无信号") {
		t.Fatalf("expected blind-guess stop-loss, got blocked=%v reason=%s", blocked, reason)
	}
	// Durable evidence resets the streak so real progress is never punished.
	g.afterToolCall(llm.ToolCall{Name: "record_fact", Arguments: `{}`}, "ok")
	if blocked, reason := g.beforeToolCall(llm.ToolCall{ID: "m10", Name: "batch_probe", Arguments: `{"base_url":"https://guess.example.com/10"}`}); blocked {
		t.Fatalf("probe after recorded evidence wrongly blocked: %s", reason)
	}
}

func TestSpinGuardHooksSkipWrapperAndUntargetedCalls(t *testing.T) {
	h := newSpinGuardHooks(SpinGuardOptions{TargetProbeBudget: 1})
	ctx := context.Background()
	for i := 0; i < 5; i++ {
		if blocked, reason := h.BeforeToolCall(ctx, llm.ToolCall{Name: "ExecuteExtraTool", Arguments: `{"tool_name":"batch_probe"}`}); blocked {
			t.Fatalf("ExecuteExtraTool wrapper blocked: %s", reason)
		}
	}
	if blocked, reason := h.BeforeToolCall(ctx, llm.ToolCall{Name: "Bash", Arguments: `{"command":"id"}`}); blocked {
		t.Fatalf("untargeted tool call blocked: %s", reason)
	}
}

func TestSpinGuardResultSignalDetection(t *testing.T) {
	if spinGuardResultHasSignal(`{"outliers_count":0,"total":12}`) {
		t.Error("all-suppressed matrix must count as a miss")
	}
	if !spinGuardResultHasSignal(`{"outliers_count":2}`) {
		t.Error("outliers must count as signal")
	}
	if spinGuardResultHasSignal("HTTP/1.1 404 Not Found") {
		t.Error("404 must count as a miss")
	}
	if !spinGuardResultHasSignal(`{"status":200,"body":"admin panel"}`) {
		t.Error("unknown successful shapes must count as signal")
	}
}
