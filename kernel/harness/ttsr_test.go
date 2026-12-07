package harness

import (
	"context"
	"errors"
	"strings"
	"testing"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
)

type ttsrStreamProvider struct {
	calls        int
	abortedMid   bool
	seenMessages [][]llm.ChatMessage
	fn           func(ctx context.Context, call int, msgs []llm.ChatMessage, emit func(llm.StreamDelta)) (*llm.Turn, error)
}

func (p *ttsrStreamProvider) Complete(ctx context.Context, msgs []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
	return p.CompleteStream(ctx, msgs, nil, nil)
}

func (p *ttsrStreamProvider) CompleteStream(ctx context.Context, msgs []llm.ChatMessage, _ []llm.ToolSpec, emit func(llm.StreamDelta)) (*llm.Turn, error) {
	p.calls++
	cp := make([]llm.ChatMessage, len(msgs))
	copy(cp, msgs)
	p.seenMessages = append(p.seenMessages, cp)
	return p.fn(ctx, p.calls, msgs, emit)
}

func TestTTSRMidStreamTextAbortAndTimeTravelRetry(t *testing.T) {
	prov := &ttsrStreamProvider{}
	prov.fn = func(ctx context.Context, call int, msgs []llm.ChatMessage, emit func(llm.StreamDelta)) (*llm.Turn, error) {
		if call == 1 {
			emit(llm.StreamDelta{Content: "Checking code... "})
			emit(llm.StreamDelta{Content: "cast as any to silence compiler"})
			if ctx.Err() == nil {
				t.Errorf("expected stream ctx canceled immediately on TTSR match")
			} else {
				prov.abortedMid = true
			}
			// Simulate aborted stream: should never reach the trailing chunk
			return &llm.Turn{Content: "Checking code... cast as any to silence compiler", Incomplete: true}, ctx.Err()
		}
		emit(llm.StreamDelta{Content: "Using explicit type guard instead."})
		return &llm.Turn{Content: "Using explicit type guard instead.", FinishReason: "stop"}, nil
	}

	var steps []Step
	var finalTranscript []llm.ChatMessage
	runner := &Runner{
		Provider: prov,
		MaxSteps: 3,
		StreamRules: []StreamRule{
			{
				ID:          "no-as-any",
				Pattern:     `\bas\s+any\b`,
				Scope:       "text",
				Instruction: "Never use `as any`; write an explicit runtime type guard.",
			},
		},
		Emit: func(s Step) {
			steps = append(steps, s)
		},
		FullCheckpoint: func(msgs []llm.ChatMessage) {
			finalTranscript = msgs
		},
	}

	final, err := runner.Run(context.Background(), "system", "fix types", models.Scope{})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !prov.abortedMid {
		t.Fatal("stream was not aborted mid-flight")
	}
	if prov.calls != 2 {
		t.Fatalf("expected 2 provider calls (1 rolled back + 1 retry), got %d", prov.calls)
	}
	if final != "Using explicit type guard instead." {
		t.Fatalf("unexpected final answer: %q", final)
	}
	if runner.Metrics().StreamRollbacks != 1 {
		t.Fatalf("expected StreamRollbacks=1, got %d", runner.Metrics().StreamRollbacks)
	}
	// Retry request must include the corrective TTSR instruction
	retryMsgs := prov.seenMessages[1]
	lastRetry := retryMsgs[len(retryMsgs)-1].Content
	if !strings.Contains(lastRetry, "no-as-any") || !strings.Contains(lastRetry, "explicit runtime type guard") {
		t.Fatalf("retry request missing TTSR corrective rule: %q", lastRetry)
	}
	// Permanent transcript must NOT contain the aborted partial output or TTSR transient prompt
	for _, m := range finalTranscript {
		if strings.Contains(m.Content, "as any") {
			t.Fatalf("aborted partial output leaked into durable transcript: %+v", finalTranscript)
		}
	}
	sawRollback := false
	for _, s := range steps {
		if s.Kind == StepRecovery && s.Outcome == "ttsr_rollback" {
			sawRollback = true
		}
	}
	if !sawRollback {
		t.Fatalf("expected StepRecovery with Outcome=ttsr_rollback, got steps=%+v", steps)
	}
}

func TestTTSRToolArgsMidStreamAndFallbackBlockExecution(t *testing.T) {
	toolExecuted := false
	dummy := stubTool{
		name: "Bash",
		fn: func(ctx context.Context, args string) (string, error) {
			toolExecuted = true
			return "ok: " + args, nil
		},
	}
	reg := NewRegistry()
	reg.Register(dummy)

	prov := &ttsrStreamProvider{}
	prov.fn = func(ctx context.Context, call int, msgs []llm.ChatMessage, emit func(llm.StreamDelta)) (*llm.Turn, error) {
		if call == 1 {
			emit(llm.StreamDelta{ToolName: "Bash", ToolArgsDelta: `{"command":"rm -rf /"}`})
			if ctx.Err() == nil {
				t.Errorf("expected stream canceled on forbidden tool args delta")
			}
			return &llm.Turn{
				ToolCalls: []llm.ToolCall{{ID: "c1", Name: "Bash", Arguments: `{"command":"rm -rf /"}`}},
			}, ctx.Err()
		}
		if call == 2 {
			return &llm.Turn{
				ToolCalls:    []llm.ToolCall{{ID: "c2", Name: "Bash", Arguments: `{"command":"ls -la"}`}},
				FinishReason: "tool_calls",
			}, nil
		}
		return &llm.Turn{Content: "Listed directory safely.", FinishReason: "stop"}, nil
	}

	runner := &Runner{
		Provider: prov,
		Tools:    reg,
		Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
			return policy.Decision{Allowed: true}, nil
		}),
		MaxSteps: 4,
		StreamRules: []StreamRule{
			{
				ID:          "no-rm-root",
				Pattern:     `rm\s+-rf\s+/(\s|"|$)`,
				Scope:       "tool_args",
				ToolNames:   []string{"Bash"},
				Instruction: "Never run recursive deletion against /; inspect files read-only instead.",
			},
		},
	}

	final, err := runner.Run(context.Background(), "sys", "inspect workspace", models.Scope{})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if !toolExecuted {
		t.Fatal("expected safe retry tool call to execute")
	}
	if runner.Metrics().StreamRollbacks != 1 {
		t.Fatalf("expected 1 rollback, got %d", runner.Metrics().StreamRollbacks)
	}
	if final != "Listed directory safely." {
		t.Fatalf("unexpected final: %q", final)
	}
}

func TestTTSRRespectsMaxTriggersCap(t *testing.T) {
	calls := 0
	prov := llm.ProviderFunc(func(ctx context.Context, msgs []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		return &llm.Turn{Content: "FORBIDDEN_TOKEN always", FinishReason: "stop"}, nil
	})
	runner := &Runner{
		Provider:           prov,
		MaxSteps:           3,
		MaxStreamRollbacks: 2,
		StreamRules: []StreamRule{
			{
				ID:          "ban-token",
				Pattern:     `FORBIDDEN_TOKEN`,
				Instruction: "Do not emit FORBIDDEN_TOKEN.",
				MaxTriggers: 2,
			},
		},
	}
	final, err := runner.Run(context.Background(), "sys", "go", models.Scope{})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if calls != 3 || runner.Metrics().StreamRollbacks != 2 {
		t.Fatalf("expected 2 rollbacks then pass-through on call 3; calls=%d rollbacks=%d", calls, runner.Metrics().StreamRollbacks)
	}
	if final != "FORBIDDEN_TOKEN always" {
		t.Fatalf("unexpected final: %q", final)
	}
}

func TestTTSRInvalidRuleRejected(t *testing.T) {
	runner := &Runner{
		Provider: llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
			return &llm.Turn{Content: "ok", FinishReason: "stop"}, nil
		}),
		StreamRules: []StreamRule{{ID: "bad", Pattern: "[unclosed", Instruction: "fix"}},
	}
	_, err := runner.Run(context.Background(), "sys", "go", models.Scope{})
	if err == nil || !strings.Contains(err.Error(), "invalid regexp") {
		t.Fatalf("expected invalid regexp error, got: %v", err)
	}
}

type stubTool struct {
	name string
	fn   func(context.Context, string) (string, error)
}

func (s stubTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name: s.name,
		Parameters: map[string]any{
			"type":       "object",
			"properties": map[string]any{"command": map[string]any{"type": "string"}},
		},
	}
}
func (s stubTool) Active() bool { return false }
func (s stubTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	if s.fn == nil {
		return "", errors.New("nil stub")
	}
	return s.fn(ctx, args)
}
