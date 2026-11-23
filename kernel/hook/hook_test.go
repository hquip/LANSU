package hook

import (
	"context"
	"errors"
	"strings"
	"testing"
	"xbai/llm"
)

func TestComposeHooksFanoutAndShortCircuit(t *testing.T) {
	t.Parallel()
	var order []string
	h1 := &Hooks{
		BeforeToolCall: func(_ context.Context, call llm.ToolCall) (bool, string) {
			order = append(order, "before-1")
			if call.Name == "blocked" {
				return true, "denied by h1"
			}
			return false, ""
		},
		AfterToolCall: func(_ context.Context, _ llm.ToolCall, _ string) {
			order = append(order, "after-1")
		},
		ToolFailure: func(_ context.Context, _ llm.ToolCall, _ string) {
			order = append(order, "fail-1")
		},
		UserPromptSubmit: func(_ context.Context, _ string) (string, error) {
			return "note-1", nil
		},
	}
	h2 := &Hooks{
		BeforeToolCall: func(_ context.Context, _ llm.ToolCall) (bool, string) {
			order = append(order, "before-2")
			return false, ""
		},
		AfterToolCall: func(_ context.Context, _ llm.ToolCall, _ string) {
			order = append(order, "after-2")
		},
		ToolFailure: func(_ context.Context, _ llm.ToolCall, _ string) {
			order = append(order, "fail-2")
		},
		UserPromptSubmit: func(_ context.Context, _ string) (string, error) {
			return "note-2", nil
		},
	}

	composed := Compose(nil, h1, h2)
	if blocked, reason := composed.RunBeforeTool(context.Background(), llm.ToolCall{Name: "blocked"}); !blocked || reason != "denied by h1" {
		t.Fatalf("expected short-circuit block, got blocked=%v reason=%q", blocked, reason)
	}
	if len(order) != 1 || order[0] != "before-1" {
		t.Fatalf("second hook should not run after block: %v", order)
	}

	composed.RunAfterTool(context.Background(), llm.ToolCall{Name: "shell"}, "error: exit 1")
	wantAfter := []string{"before-1", "after-1", "after-2", "fail-1", "fail-2"}
	if strings.Join(order, ",") != strings.Join(wantAfter, ",") {
		t.Fatalf("order=%v want %v", order, wantAfter)
	}

	promptExtra, err := composed.RunUserPromptSubmit(context.Background(), "goal")
	if err != nil || promptExtra != "note-1\nnote-2" {
		t.Fatalf("promptExtra=%q err=%v", promptExtra, err)
	}
}

func TestRunObserverCollectsBoundedSignalsAndMemoryIDs(t *testing.T) {
	t.Parallel()
	var completed RunSummary
	var called bool
	obs := NewRunObserver(ObserverOptions{
		MaxFailureSamples: 2,
		MaxFieldRunes:     12,
		OnComplete: func(_ context.Context, summary RunSummary) {
			called = true
			completed = summary
		},
	})
	h := obs.Hooks()
	ctx := context.Background()

	h.RunSessionStart(ctx, SessionEvent{SessionID: "sess-42", Goal: "verify endpoint authorization"})
	h.RunAfterModel(ctx, 1, &llm.Turn{}, nil)
	h.RunAfterModel(ctx, 2, nil, errors.New("rate limit"))
	obs.RecordMemoryIDs([]string{"m-2", "m-1", "m-1"})

	h.RunAfterTool(ctx, llm.ToolCall{Name: "http_get", Arguments: `{"url":"http://a"}`}, "200 OK")
	h.RunAfterTool(ctx, llm.ToolCall{Name: "http_get", Arguments: `{"url":"http://b"}`}, "error: timeout on host")
	h.RunAfterTool(ctx, llm.ToolCall{Name: "shell", Arguments: `{"cmd":"very long command line"}`}, "error: permission denied")
	h.RunAfterTool(ctx, llm.ToolCall{Name: "shell", Arguments: `{"cmd":"third fail"}`}, "error: third failure dropped")
	h.RunSessionEnd(ctx, SessionEvent{SessionID: "sess-42", Error: ""})

	if !called {
		t.Fatal("OnComplete callback was not fired on SessionEnd")
	}
	if completed.SessionID != "sess-42" || completed.ModelSteps != 2 || completed.ModelErrors != 1 {
		t.Fatalf("unexpected model summary: %+v", completed)
	}
	if completed.TotalToolCalls != 4 || completed.TotalToolFailures != 3 {
		t.Fatalf("unexpected tool counters: %+v", completed)
	}
	if len(completed.FailureSamples) != 2 {
		t.Fatalf("failure samples should cap at 2, got %d", len(completed.FailureSamples))
	}
	if !strings.HasSuffix(completed.FailureSamples[1].Arguments, "...") {
		t.Fatalf("long arguments should be truncated: %q", completed.FailureSamples[1].Arguments)
	}
	if strings.Join(completed.ConsultedMemoryIDs, ",") != "m-1,m-2" {
		t.Fatalf("ConsultedMemoryIDs=%v want [m-1 m-2]", completed.ConsultedMemoryIDs)
	}
}
