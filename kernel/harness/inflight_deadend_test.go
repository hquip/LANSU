package harness

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"xbai/llm"
	"xbai/scope"
)

func TestRunnerInFlightDeadEndRewindAndRecover(t *testing.T) {
	reg := NewRegistry()
	callNo := 0
	reg.Register(spinTestTool{name: "probe", fn: func(args string) (string, error) {
		callNo++
		switch callNo {
		case 1:
			return `{"status":200,"endpoint":"/api/orders","note":"baseline ok"}`, nil
		case 2, 3:
			return "403 Forbidden - Cloudflare WAF blocked request", nil
		default:
			return `{"status":200,"bypass":"json_body","data":"verified"}`, nil
		}
	}})

	turn := 0
	var seenRewindDirective bool
	var turn4MsgCount int
	var turn3MsgCount int
	var turn4HadStaleWAF bool

	var steps []Step
	r := &Runner{
		Tools:                reg,
		MaxSteps:             10,
		InFlightDeadEndTurns: 2,
		MaxInFlightRewinds:   2,
		Emit: func(st Step) {
			steps = append(steps, st)
		},
		Provider: llm.ProviderFunc(func(_ context.Context, msgs []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
			turn++
			if turn == 3 {
				turn3MsgCount = len(msgs)
			}
			if turn == 4 {
				turn4MsgCount = len(msgs)
				for _, m := range msgs {
					if strings.Contains(m.Content, "[in-flight dead-end rewind #1/2]") {
						seenRewindDirective = true
					}
					if m.Role == "tool" && strings.Contains(m.Content, "Cloudflare WAF blocked") {
						turn4HadStaleWAF = true
					}
				}
			}
			if turn <= 4 {
				return &llm.Turn{
					ToolCalls: []llm.ToolCall{{
						ID:        fmt.Sprintf("call-%d", turn),
						Name:      "probe",
						Arguments: fmt.Sprintf(`{"attempt":%d}`, turn),
					}},
				}, nil
			}
			return &llm.Turn{Content: "recovered after pivot"}, nil
		}),
	}

	final, err := r.Run(context.Background(), "system", "goal", scope.Scope{})
	if err != nil {
		t.Fatalf("expected run to recover after in-flight rewind, got err=%v", err)
	}
	if final != "recovered after pivot" {
		t.Fatalf("unexpected final response: %q", final)
	}
	if !seenRewindDirective {
		t.Fatal("expected turn 4 messages to include [in-flight dead-end rewind #1/2] directive")
	}
	if turn4HadStaleWAF {
		t.Fatal("expected stalled WAF tool outputs from turns 2-3 to be pruned from active working messages")
	}
	if turn4MsgCount >= turn3MsgCount+2 {
		t.Fatalf("expected rewound message slice on turn 4 (%d) to drop stalled turns vs turn 3 (%d)", turn4MsgCount, turn3MsgCount)
	}

	var sawRecoveryStep bool
	for _, st := range steps {
		if st.Kind == StepRecovery && st.Outcome == "inflight_deadend_rewind" {
			sawRecoveryStep = true
			break
		}
	}
	if !sawRecoveryStep {
		t.Fatalf("expected StepRecovery{Outcome: inflight_deadend_rewind} in result steps: %+v", steps)
	}
}

func TestRunnerInFlightDeadEndRewindRespectsCap(t *testing.T) {
	reg := NewRegistry()
	reg.Register(spinTestTool{name: "probe", fn: func(string) (string, error) {
		return "429 Too Many Requests - rate limit exceeded", nil
	}})

	turn := 0
	var steps []Step
	r := &Runner{
		Tools:                     reg,
		MaxSteps:                  12,
		MaxConsecutiveFailedTurns: 6,
		InFlightDeadEndTurns:      2,
		MaxInFlightRewinds:        1,
		Emit: func(st Step) {
			steps = append(steps, st)
		},
		Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
			turn++
			if turn >= 7 {
				return &llm.Turn{Content: "stopping cleanly after cap"}, nil
			}
			return &llm.Turn{
				ToolCalls: []llm.ToolCall{{
					ID:        fmt.Sprintf("cap-%d", turn),
					Name:      "probe",
					Arguments: fmt.Sprintf(`{"n":%d}`, turn),
				}},
			}, nil
		}),
	}

	_, err := r.Run(context.Background(), "system", "goal", scope.Scope{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	rewinds := 0
	for _, st := range steps {
		if st.Kind == StepRecovery && st.Outcome == "inflight_deadend_rewind" {
			rewinds++
		}
	}
	if rewinds != 1 {
		t.Fatalf("expected exactly 1 in-flight rewind under MaxInFlightRewinds=1, got %d", rewinds)
	}
}

func TestIsStalledToolResultClassification(t *testing.T) {
	stalled := []string{
		"error: connection refused",
		"blocked: target out of scope",
		"HTTP/1.1 403 Forbidden - Access Denied by WAF",
		"429 Too Many Requests",
		"context deadline exceeded",
	}
	for _, s := range stalled {
		if !isStalledToolResult(s) {
			t.Errorf("expected stalled classification for %q", s)
		}
	}
	clean := []string{
		`{"status":200,"items":[{"id":1}]}`,
		"found 3 endpoints: /api/users, /api/orders",
	}
	for _, s := range clean {
		if isStalledToolResult(s) {
			t.Errorf("expected non-stalled classification for %q", s)
		}
	}
}

func TestSafeRewindBoundaryNeverSplitsToolBatch(t *testing.T) {
	msgs := []llm.ChatMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "goal"},
		{Role: "assistant", ToolCalls: []llm.ToolCall{{ID: "c1", Name: "probe"}, {ID: "c2", Name: "probe"}}},
		{Role: "tool", ToolCallID: "c1", Content: "ok1"},
		{Role: "tool", ToolCallID: "c2", Content: "ok2"},
		{Role: "assistant", ToolCalls: []llm.ToolCall{{ID: "c3", Name: "probe"}}},
		{Role: "tool", ToolCallID: "c3", Content: "error: blocked"},
	}

	// Exact end of batch 1 is safe.
	if got := safeRewindBoundary(msgs, 5); got != 5 {
		t.Fatalf("expected boundary 5 after complete batch 1, got %d", got)
	}
	// Cutting inside batch 1's tool results (index 4 or 3) must step back to 2 (before assistant tool_calls).
	for _, bad := range []int{3, 4} {
		if got := safeRewindBoundary(msgs, bad); got != 2 {
			t.Fatalf("cut=%d split tool batch; want safe boundary 2, got %d", bad, got)
		}
	}
	// Cutting directly after assistant tool_calls (index 6) must step back to 5.
	if got := safeRewindBoundary(msgs, 6); got != 5 {
		t.Fatalf("cut=6 left dangling tool_calls; want 5, got %d", got)
	}
	// Stale pre-compaction index larger than len(msgs) clamps safely without panic.
	if got := safeRewindBoundary(msgs, 99); got != len(msgs) {
		t.Fatalf("expected clamp to %d, got %d", len(msgs), got)
	}
}
