package agent

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"xbai/llm"
	"xbai/scope"
	actool "xbai/tool"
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

func TestSpinGuardBashResultSignalDetection(t *testing.T) {
	for _, tt := range []struct {
		name   string
		result string
		signal bool
	}{
		{"negative batch", "/missing -> 404\n\nHTTP/1.1 404 Not Found\n0 hits", false},
		{"zero results", "no results", false},
		{"mixed batch", "/missing 404\n/found 200", true},
		{"mixed line", "404 /missing; found /available", true},
		{"nonzero count", "404 /missing\n10 hits", true},
		{"number in path", "/fixture-404", true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			h := newSpinGuardHooks(SpinGuardOptions{BlindMissStreak: 1})
			call := llm.ToolCall{ID: "shell", Name: "Bash", Arguments: `{"command":"fixture"}`}
			if blocked, reason := h.BeforeToolCall(ctx, call); blocked {
				t.Fatalf("first call blocked: %s", reason)
			}
			got := h.RewriteToolResult(ctx, call, tt.result)
			if strings.Contains(got, workerStopNotice) == tt.signal {
				t.Fatalf("signal=%v, result after hook: %q", tt.signal, got)
			}
		})
	}
}

func TestSpinGuardStopsChangingShellCallsAndNoticesOnce(t *testing.T) {
	ctx := context.Background()
	h := newSpinGuardHooks(SpinGuardOptions{BlindMissStreak: 3})
	for i, result := range []string{"HTTP 404\nHTTP 404", "no results", ""} {
		call := llm.ToolCall{ID: fmt.Sprintf("shell-%d", i), Name: "Bash", Arguments: fmt.Sprintf(`{"command":"fixture %d"}`, i)}
		if blocked, reason := h.BeforeToolCall(ctx, call); blocked {
			t.Fatalf("shell call %d blocked too early: %s", i, reason)
		}
		got := h.RewriteToolResult(ctx, call, result)
		if i < 2 && got != result {
			t.Fatalf("unexpected early notice: %q", got)
		}
		if i == 2 && strings.Count(got, workerStopNotice) != 1 {
			t.Fatalf("missing one-time footer: %q", got)
		}
	}

	for _, call := range []llm.ToolCall{
		{Name: "Bash", Arguments: `{"command":"another fixture"}`},
		{Name: "http_get", Arguments: `{"url":"https://different.example.test/"}`},
	} {
		if blocked, reason := h.BeforeToolCall(ctx, call); !blocked || strings.Contains(reason, workerStopNotice) {
			t.Fatalf("probe %s after cap: blocked=%v reason=%q", call.Name, blocked, reason)
		}
	}
	for _, name := range []string{"report_finding", "record_fact", "save_investigation_progress"} {
		call := llm.ToolCall{Name: name}
		if blocked, reason := h.BeforeToolCall(ctx, call); blocked {
			t.Fatalf("settlement tool %s blocked: %s", name, reason)
		}
		if got := h.RewriteToolResult(ctx, call, "saved"); got != "saved" {
			t.Fatalf("notice repeated after %s: %q", name, got)
		}
	}
	for _, name := range []string{"get_task_analysis_result", "get_task_analysis_results", "get_requested_task_step"} {
		if blocked, reason := h.BeforeToolCall(ctx, llm.ToolCall{Name: name}); blocked {
			t.Fatalf("requested result tool %s blocked: %s", name, reason)
		}
	}
}

func TestSpinGuardDurableProgressResetsRunMissStreak(t *testing.T) {
	for _, name := range []string{"record_fact", "report_finding", "record_loot", "record_intelligence", "insert_assets", "record_source_sink_result"} {
		t.Run(name, func(t *testing.T) {
			g := newSpinGuard(SpinGuardOptions{})
			for i := 0; i < workerRunMissLimit-1; i++ {
				call := llm.ToolCall{Name: "http_get", Arguments: fmt.Sprintf(`{"url":"https://first.example.test/%d"}`, i)}
				if blocked, reason := g.beforeToolCall(call); blocked {
					t.Fatalf("probe blocked before threshold: %s", reason)
				}
				g.afterToolCall(call, "HTTP 404")
			}
			write := llm.ToolCall{Name: name}
			g.afterToolCall(write, "error: not saved")
			if g.runMissStreak != workerRunMissLimit-1 {
				t.Fatalf("failed write reset run misses: %d", g.runMissStreak)
			}
			g.afterToolCall(write, "saved")
			if g.runMissStreak != 0 || g.targets["first.example.test"].missStreak != 0 {
				t.Fatalf("progress did not reset misses: run=%d target=%d", g.runMissStreak, g.targets["first.example.test"].missStreak)
			}
			call := llm.ToolCall{Name: "http_get", Arguments: `{"url":"https://second.example.test/"}`}
			if got := g.afterToolCall(call, "HTTP 404"); got != "HTTP 404" {
				t.Fatalf("first miss after progress tripped cap: %q", got)
			}
		})
	}
}

func TestSpinGuardSettlesLongIntentWithUnreportedEvidence(t *testing.T) {
	for _, byTime := range []bool{false, true} {
		name := "turns"
		if byTime {
			name = "time"
		}
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			g := newSpinGuard(SpinGuardOptions{})
			h := g.Hooks()
			fact := llm.ToolCall{Name: "record_fact"}
			h.RewriteToolResult(ctx, fact, "fact recorded: 1")
			if byTime {
				g.startedAt = time.Now().Add(-workerEvidenceTimeLimit)
			} else {
				h.BeforeModel(ctx, workerEvidenceTurnLimit)
			}
			read := llm.ToolCall{Name: "list_facts"}
			if got := h.RewriteToolResult(ctx, read, "facts"); !strings.HasPrefix(got, "facts\n\n") || !strings.Contains(got, workerStopNotice) {
				t.Fatalf("missing evidence settlement footer: %q", got)
			}
			if blocked, _ := h.BeforeToolCall(ctx, llm.ToolCall{Name: "Bash"}); !blocked {
				t.Fatal("shell call allowed after evidence deadline")
			}
		})
	}
}

func TestSpinGuardLeavesScopeEnforcementInPlace(t *testing.T) {
	ctx := context.Background()
	h := newSpinGuardHooks(SpinGuardOptions{})
	get := actool.NewHTTPGetTool()
	call := llm.ToolCall{Name: get.Spec().Name, Arguments: `{"url":"https://outside.example.test/"}`}
	if blocked, reason := h.BeforeToolCall(ctx, call); blocked {
		t.Fatalf("guard unexpectedly blocked before the scope gate: %s", reason)
	}
	if _, err := get.Call(ctx, call.Arguments, scope.Scope{AllowedDomains: []string{"inside.example.test"}}); err == nil || !strings.Contains(err.Error(), "out of scope") {
		t.Fatalf("expected scope denial, got %v", err)
	}
}
