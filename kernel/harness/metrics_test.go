package harness

import (
	"context"
	"errors"
	"testing"
	"time"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

type failedMetricsProvider struct{}

func (failedMetricsProvider) Complete(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
	return nil, llm.FinalModelFailure(&llm.HTTPFailure{Status: 503, Detail: "unavailable"})
}

func TestMetricsCountFailedModelRequest(t *testing.T) {
	runner := &Runner{Provider: failedMetricsProvider{}}
	_, err := runner.Run(context.Background(), "system", "goal", models.Scope{})
	var status *llm.HTTPFailure
	if !errors.As(err, &status) || status.Status != 503 {
		t.Fatalf("model failure lost: %v", err)
	}
	m := runner.Metrics()
	if m.ModelCalls != 1 || m.ToolCalls != 0 || m.Usage.Total != 0 {
		t.Fatalf("failed request metrics are misleading: %+v", m)
	}
}

func TestMetricsAfterRun(t *testing.T) {
	provider := &sequenceProvider{toolName: "writer", toolArgs: `{"path":"a.txt"}`}
	tool := &testTool{name: "writer", effects: policy.Effects{policy.EffectRead}}
	registry := NewRegistry()
	registry.Register(tool)
	runner := &Runner{
		Provider: provider,
		Tools:    registry,
		Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
			return policy.Decision{Allowed: true}, nil
		}),
	}
	if _, err := runner.Run(context.Background(), "system", "goal", models.Scope{}); err != nil {
		t.Fatal(err)
	}
	m := runner.Metrics()
	if m.ModelCalls != 2 {
		t.Fatalf("model calls = %d, want 2", m.ModelCalls)
	}
	if m.ToolCalls != 1 {
		t.Fatalf("tool calls = %d, want 1", m.ToolCalls)
	}
	if m.Steps < 1 {
		t.Fatalf("steps = %d, want >= 1", m.Steps)
	}
	st, ok := m.Tools["writer"]
	if !ok || st.Calls != 1 || st.Errors != 0 {
		t.Fatalf("writer stat = %#v ok=%v", st, ok)
	}
}

func TestRecordToolCallClassifiesErrors(t *testing.T) {
	r := &Runner{}
	r.recordToolCall("t", "error: boom", 5*time.Millisecond)
	r.recordToolCall("t", "TOOL_OK", 0)
	r.recordToolCall("t", "blocked: nope", 0)
	r.recordToolBlocked("t")

	m := runnerToolStat(r, "t")
	if m.Calls != 3 {
		t.Fatalf("calls = %d, want 3", m.Calls)
	}
	if m.Errors != 2 {
		t.Fatalf("errors = %d, want 2 (error + blocked prefixes)", m.Errors)
	}
	if m.Blocked != 1 {
		t.Fatalf("blocked = %d, want 1", m.Blocked)
	}
	if m.Millis < 5 {
		t.Fatalf("millis = %d, want >= 5", m.Millis)
	}
}

func runnerToolStat(r *Runner, name string) ToolStat {
	return r.Metrics().Tools[name]
}
