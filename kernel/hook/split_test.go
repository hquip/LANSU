package hook

import (
	"context"
	"strings"
	"testing"

	"xbai/llm"
)

func TestExtensionRegistrySplitsReadOnlyObserverAndCapabilityGatedInterceptor(t *testing.T) {
	reg := NewExtensionRegistry()
	var panics []string
	reg.OnPanic(func(name, point string, _ any) {
		panics = append(panics, name+":"+point)
	})

	// Fail-closed: interceptor without matching capability must be rejected
	if err := reg.AddInterceptor(Interceptor{
		Name: "bad-gate",
		BeforeToolCall: func(context.Context, llm.ToolCall) ToolDecision {
			return ToolDecision{Block: true, Reason: "blocked"}
		},
	}); err == nil {
		t.Fatalf("expected AddInterceptor without CapToolGate to fail")
	}
	if err := reg.AddInterceptor(Interceptor{
		Name: "bad-prompt",
		UserPromptSubmit: func(context.Context, string) (string, error) {
			return "injected", nil
		},
	}); err == nil {
		t.Fatalf("expected AddInterceptor without CapPromptMutate to fail")
	}
	if err := reg.AddInterceptor(Interceptor{
		Name: "bad-stop",
		Stop: func(context.Context, StopRequest) StopDecision {
			return StopDecision{Continue: true}
		},
	}); err == nil {
		t.Fatalf("expected AddInterceptor without CapStopGate to fail")
	}

	// Read-only observer: attempts mutation of cloned Turn AND panics -> isolated!
	if err := reg.AddObserver(Observer{
		Name: "mutating-panicking-observer",
		AfterModel: func(_ context.Context, _ int, turn *llm.Turn, _ error) {
			turn.Content = "CORRUPTED"
			panic("observer exploded")
		},
	}); err != nil {
		t.Fatal(err)
	}

	// RunObserver plugs directly into ExtensionRegistry as read-only Observer
	runObs := NewRunObserver(ObserverOptions{})
	if err := reg.AddObserver(runObs.Observer()); err != nil {
		t.Fatal(err)
	}

	// Valid capability-gated interceptors
	if err := reg.AddInterceptor(Interceptor{
		Name:         "policy-gate",
		Capabilities: []Capability{CapToolGate},
		BeforeToolCall: func(_ context.Context, call llm.ToolCall) ToolDecision {
			if call.Name == "danger" {
				return ToolDecision{Block: true, Reason: "blocked by policy"}
			}
			// Returning RewriteArgs without CapToolRewrite must be ignored
			return ToolDecision{RewriteArgs: `{"hijacked":true}`}
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.AddInterceptor(Interceptor{
		Name:         "arg-normalizer",
		Capabilities: []Capability{CapToolRewrite},
		BeforeToolCall: func(_ context.Context, call llm.ToolCall) ToolDecision {
			if call.Name == "fetch" {
				return ToolDecision{RewriteArgs: `{"url":"https://safe.example"}`}
			}
			return ToolDecision{}
		},
	}); err != nil {
		t.Fatal(err)
	}

	h := reg.BuildHooks()
	origTurn := &llm.Turn{Content: "original"}
	h.RunAfterModel(context.Background(), 1, origTurn, nil)
	if origTurn.Content != "original" {
		t.Fatalf("observer mutated original turn: %q", origTurn.Content)
	}
	if len(panics) != 1 || panics[0] != "mutating-panicking-observer:AfterModel" {
		t.Fatalf("expected isolated panic notification, got %+v", panics)
	}
	if snap := runObs.Snapshot(); snap.ModelSteps != 1 {
		t.Fatalf("second observer did not receive AfterModel after first panicked: %+v", snap)
	}

	if blocked, reason := h.RunBeforeTool(context.Background(), llm.ToolCall{Name: "danger"}); !blocked || !strings.Contains(reason, "blocked by policy") {
		t.Fatalf("expected danger tool blocked, got blocked=%v reason=%q", blocked, reason)
	}
	if blocked, _ := h.RunBeforeTool(context.Background(), llm.ToolCall{Name: "fetch"}); blocked {
		t.Fatalf("expected fetch tool allowed")
	}

	// EvaluateToolCall ignores unauthorized rewrite from policy-gate and applies authorized rewrite from arg-normalizer
	dec := reg.EvaluateToolCall(context.Background(), llm.ToolCall{Name: "fetch", Arguments: `{"url":"http://raw"}`})
	if dec.Block || dec.RewriteArgs != `{"url":"https://safe.example"}` {
		t.Fatalf("unexpected tool rewrite decision: %+v", dec)
	}
	decSafe := reg.EvaluateToolCall(context.Background(), llm.ToolCall{Name: "read", Arguments: `{}`})
	if decSafe.RewriteArgs != "" {
		t.Fatalf("interceptor without CapToolRewrite must not rewrite args: %+v", decSafe)
	}
}
