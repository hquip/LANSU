package harness

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xbai/config"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
	"xbai/tool"
)

func TestRunnerControlQueueSteerSkipsRemainingToolsAndFollowUpContinues(t *testing.T) {
	ctrl := NewControlQueue()
	var secondToolRan atomic.Bool

	reg := NewRegistry()
	reg.Register(tool.Define(tool.Definition{
		Name:        "step_one",
		Description: "first tool injects steering",
		Schema:      map[string]any{"type": "object"},
		Execute: func(_ context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			ctrl.Steer("stop old plan and pivot immediately")
			return tool.Text("step_one_done"), nil
		},
	}))
	reg.Register(tool.Define(tool.Definition{
		Name:        "step_two",
		Description: "mutating tool serialized after step_one",
		Schema:      map[string]any{"type": "object"},
		Execute: func(_ context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			secondToolRan.Store(true)
			return tool.Text("step_two_ran"), nil
		},
	}))

	faux := llm.NewFauxProvider(
		// Turn 1: emit 2 sequential (non-readonly) tool calls; tool 1 injects steer -> tool 2 must be skipped
		llm.FauxStep{
			Model: "faux-steer",
			ToolCalls: []llm.ToolCall{
				{ID: "tc_1", Name: "step_one", Arguments: `{}`},
				{ID: "tc_2", Name: "step_two", Arguments: `{}`},
			},
			Usage: llm.TokenUsage{Input: 100, Output: 25},
		},
		// Turn 2: responds to steered turn; enqueue a follow-up right as model responds
		llm.FauxStep{
			Model: "faux-steer",
			Handle: func(_ context.Context, call llm.FauxCall) (*llm.FauxStep, error) {
				// Confirm synthetic skipped tool_result for tc_2 AND steering user message are present
				hasSkipped := false
				hasSteer := false
				for _, m := range call.Messages {
					if m.Role == "tool" && m.ToolCallID == "tc_2" && strings.Contains(m.Content, "skipped") {
						hasSkipped = true
					}
					if m.Role == "user" && strings.Contains(m.Content, "pivot immediately") {
						hasSteer = true
					}
				}
				if !hasSkipped {
					return nil, errors.New("missing synthetic skipped tool_result for tc_2")
				}
				if !hasSteer {
					return nil, errors.New("missing injected steering message")
				}
				ctrl.FollowUp("now summarize the pivot")
				return &llm.FauxStep{
					Model:  "faux-steer",
					Deltas: []string{"pivoted answer"},
					Usage:  llm.TokenUsage{Input: 140, Output: 20},
				}, nil
			},
		},
		// Turn 3: executes follow-up automatically before runner returns
		llm.FauxStep{
			Model:          "faux-steer",
			FirstByteDelay: 5 * time.Millisecond,
			Deltas:         []string{"final ", "summary"},
			Usage:          llm.TokenUsage{Input: 160, Output: 15},
		},
	)

	var seenSteerStep, seenFollowUpStep bool
	runner := &Runner{
		Cfg:        config.LLMConfig{Model: "faux-steer", MaxContextChars: 100000, Stream: true},
		Provider:   faux,
		Tools:      reg,
		MaxSteps:   8,
		LLMRetries: -1,
		Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
			return policy.Decision{Allowed: true}, nil
		}),
		Control: ctrl,
		Emit: func(st Step) {
			if st.Outcome == "steer" {
				seenSteerStep = true
			}
			if st.Outcome == "follow_up" {
				seenFollowUpStep = true
			}
		},
	}

	final, err := runner.Run(context.Background(), "", "start", models.Scope{})
	if err != nil {
		t.Fatalf("runner.Run err: %v", err)
	}
	if secondToolRan.Load() {
		t.Fatalf("step_two should have been skipped when steer arrived during step_one")
	}
	if final != "final summary" {
		t.Fatalf("expected follow-up final answer, got %q", final)
	}
	if !seenSteerStep || !seenFollowUpStep {
		t.Fatalf("expected both steer and follow_up step events: steer=%v followUp=%v", seenSteerStep, seenFollowUpStep)
	}
	m := runner.Metrics()
	if m.SteerInjected != 1 || m.FollowUpsRun != 1 {
		t.Fatalf("unexpected control metrics: %+v", m)
	}
	if m.Phases.ModelMS < 0 || m.Phases.FirstTokenMS <= 0 || len(m.Spans) == 0 {
		t.Fatalf("expected populated phase telemetry & spans: phases=%+v spans=%d", m.Phases, len(m.Spans))
	}
}

func TestRunnerControlQueueAbortCancelsBlockedProvider(t *testing.T) {
	ctrl := NewControlQueue()
	started := make(chan struct{})
	faux := llm.NewFauxProvider(llm.FauxStep{
		Model: "faux-hang",
		Hang:  true,
	}).OnCall(func(_ llm.FauxCall) {
		close(started)
	})

	runner := &Runner{
		Cfg:      config.LLMConfig{Model: "faux-hang", MaxContextChars: 100000, Stream: true},
		Provider: faux,
		Tools:    NewRegistry(),
		MaxSteps: 4,
		Control:  ctrl,
	}

	errCh := make(chan error, 1)
	go func() {
		_, err := runner.Run(context.Background(), "", "hang", models.Scope{})
		errCh <- err
	}()

	<-started
	if !ctrl.Abort("user_cancelled") {
		t.Fatalf("expected Abort to report active run")
	}
	select {
	case err := <-errCh:
		if !errors.Is(err, ErrAborted) {
			t.Fatalf("expected ErrAborted, got %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatalf("runner did not abort promptly")
	}
}
