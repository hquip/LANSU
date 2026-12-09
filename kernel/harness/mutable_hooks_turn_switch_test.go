package harness

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"xbai/config"
	"xbai/hook"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
	"xbai/tool"
)

func TestRunnerMutableHooksBeforeSettleAndPerTurnModelSwitch(t *testing.T) {
	reg := NewRegistry()
	reg.Register(tool.Define(tool.Definition{
		Name:        "noisy_probe",
		Description: "returns noisy HTML",
		Schema:      map[string]any{"type": "object"},
		Execute: func(_ context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			return tool.Text("RAW_NOISE::SECRET_TOKEN=ok::" + strings.Repeat("X", 200)), nil
		},
	}))

	var seenTurn2Model, seenTurn2Effort string
	var seenRewrittenTool, seenRewrittenCtx, seenSettleCheck bool

	faux := llm.NewFauxProvider(
		// Step 1: call noisy_probe
		llm.FauxStep{
			Model:     "cheap-fast",
			ToolCalls: []llm.ToolCall{{ID: "tc_1", Name: "noisy_probe", Arguments: `{}`}},
		},
		// Step 2: inspect rewritten tool result + rewritten context + dynamically switched model/effort -> emit unverified answer
		llm.FauxStep{
			Handle: func(ctx context.Context, call llm.FauxCall) (*llm.FauxStep, error) {
				ov := llm.TurnOverrideFrom(ctx)
				seenTurn2Model = ov.Model
				seenTurn2Effort = ov.ReasoningEffort
				for _, m := range call.Messages {
					if m.Role == "tool" && strings.Contains(m.Content, "[TRIMMED]") && !strings.Contains(m.Content, strings.Repeat("X", 100)) {
						seenRewrittenTool = true
					}
					if strings.Contains(m.Content, "[CTX_INJECTED_STEP_2]") {
						seenRewrittenCtx = true
					}
				}
				return &llm.FauxStep{Model: ov.Model, Deltas: []string{"draft unverified"}}, nil
			},
		},
		// Step 3: after BeforeSettle veto, emit verified final
		llm.FauxStep{
			Handle: func(_ context.Context, call llm.FauxCall) (*llm.FauxStep, error) {
				for _, m := range call.Messages {
					if m.Role == "user" && strings.Contains(m.Content, "[settlement check]") {
						seenSettleCheck = true
					}
				}
				if !seenSettleCheck {
					return nil, errors.New("expected settlement check prompt on step 3")
				}
				return &llm.FauxStep{Model: "deep-pro", Deltas: []string{"VERIFIED final report"}}, nil
			},
		},
	)

	ext := hook.NewExtensionRegistry()
	_ = ext.AddInterceptor(hook.Interceptor{
		Name:         "trim-tool-out",
		Capabilities: []hook.Capability{hook.CapToolResultRewrite},
		RewriteToolResult: func(_ context.Context, call llm.ToolCall, res string) string {
			if call.Name == "noisy_probe" {
				return "[TRIMMED] SECRET_TOKEN=ok"
			}
			return res
		},
	})
	_ = ext.AddInterceptor(hook.Interceptor{
		Name:         "ctx-mutator",
		Capabilities: []hook.Capability{hook.CapContextRewrite},
		RewriteModelMessages: func(_ context.Context, step int, msgs []llm.ChatMessage) []llm.ChatMessage {
			if step == 2 {
				msgs = append(msgs, llm.UserText("[CTX_INJECTED_STEP_2]"))
			}
			return msgs
		},
	})
	_ = ext.AddInterceptor(hook.Interceptor{
		Name:         "settle-verifier",
		Capabilities: []hook.Capability{hook.CapSettleGate},
		BeforeSettle: func(_ context.Context, req hook.SettleRequest) hook.SettleDecision {
			if !strings.Contains(req.Final, "VERIFIED") {
				return hook.SettleDecision{Continue: true, InjectPrompt: "Missing VERIFIED marker"}
			}
			return hook.SettleDecision{}
		},
	})

	runner := &Runner{
		Cfg:        config.LLMConfig{Model: "cheap-fast", MaxContextChars: 100000, Stream: true},
		Provider:   faux,
		Tools:      reg,
		Hooks:      ext.BuildHooks(),
		MaxSteps:   6,
		LLMRetries: -1,
		Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
			return policy.Decision{Allowed: true}, nil
		}),
		SelectTurnModel: func(_ context.Context, req TurnModelRequest) TurnModelDecision {
			if req.StepNo >= 2 {
				return TurnModelDecision{
					Model:           "deep-pro",
					ThinkingType:    "enabled",
					ReasoningEffort: "high",
					Reason:          "escalate after probe",
				}
			}
			return TurnModelDecision{}
		},
	}

	final, err := runner.Run(context.Background(), "", "probe target", models.Scope{})
	if err != nil {
		t.Fatalf("runner.Run err: %v", err)
	}
	if final != "VERIFIED final report" {
		t.Fatalf("unexpected final: %q", final)
	}
	if !seenRewrittenTool || !seenRewrittenCtx || !seenSettleCheck {
		t.Fatalf("expected all hooks active: tool=%v ctx=%v settle=%v", seenRewrittenTool, seenRewrittenCtx, seenSettleCheck)
	}
	if seenTurn2Model != "deep-pro" || seenTurn2Effort != "high" {
		t.Fatalf("expected turn 2 model escalation deep-pro/high, got %q/%q", seenTurn2Model, seenTurn2Effort)
	}
}

func TestControlQueueFilePersistenceAcrossRestart(t *testing.T) {
	storePath := filepath.Join(t.TempDir(), "queue.json")
	q1 := NewControlQueue()
	if err := q1.WithStore(NewFileControlStore(storePath)); err != nil {
		t.Fatalf("WithStore q1: %v", err)
	}
	q1.Steer("pivot to /admin")
	q1.FollowUp("verify IDOR on /orders")
	q1.FollowUp("generate report")

	// Simulate process restart with a fresh ControlQueue bound to the same store
	q2 := NewControlQueue()
	if err := q2.WithStore(NewFileControlStore(storePath)); err != nil {
		t.Fatalf("WithStore q2: %v", err)
	}
	if s := q2.DrainSteer(); len(s) != 1 || s[0] != "pivot to /admin" {
		t.Fatalf("expected restored steer, got %+v", s)
	}
	if f1 := q2.DrainFollowUp(); len(f1) != 1 || f1[0] != "verify IDOR on /orders" {
		t.Fatalf("expected restored followUp #1, got %+v", f1)
	}

	// Second restart should still hold only followUp #2
	q3 := NewControlQueue()
	if err := q3.WithStore(NewFileControlStore(storePath)); err != nil {
		t.Fatalf("WithStore q3: %v", err)
	}
	if ps, pf := q3.Pending(); ps != 0 || pf != 1 {
		t.Fatalf("expected 0 steer / 1 followUp after restart, got %d/%d", ps, pf)
	}
	if f2 := q3.DrainFollowUp(); len(f2) != 1 || f2[0] != "generate report" {
		t.Fatalf("expected restored followUp #2, got %+v", f2)
	}
}
