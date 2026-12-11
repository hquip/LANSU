package harness

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"xbai/config"
	"xbai/contextview"
	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
	"xbai/tool"
)

type scriptedProvider struct {
	turns    []*llm.Turn
	calls    int
	specs    [][]llm.ToolSpec
	messages [][]llm.ChatMessage
}

func (p *scriptedProvider) Complete(_ context.Context, msgs []llm.ChatMessage, tools []llm.ToolSpec) (*llm.Turn, error) {
	p.specs = append(p.specs, append([]llm.ToolSpec(nil), tools...))
	p.messages = append(p.messages, append([]llm.ChatMessage(nil), msgs...))
	idx := p.calls
	p.calls++
	if idx >= len(p.turns) {
		return &llm.Turn{Content: "done", FinishReason: "stop"}, nil
	}
	return p.turns[idx], nil
}

type countingReadTool struct {
	name  string
	calls atomic.Int32
}

func (t *countingReadTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{Name: t.name, Description: "read-only test tool", Parameters: map[string]any{"type": "object"}}
}
func (*countingReadTool) Active() bool                           { return false }
func (*countingReadTool) EffectsFor(string) permission.Effects   { return permission.Effects{permission.EffectRead} }
func (*countingReadTool) IsConcurrencySafe(string) bool          { return true }
func (t *countingReadTool) Call(context.Context, string, scope.Scope) (string, error) {
	n := t.calls.Add(1)
	return fmt.Sprintf("read-output-%d-%s", n, strings.Repeat("x", 600)), nil
}

func TestStopHookAfterLengthContinuationRestoresToolsAndPopulatesSettling(t *testing.T) {
	reg := tool.NewRegistry()
	rd := &countingReadTool{name: "save_progress"}
	reg.Register(rd)

	prov := &scriptedProvider{
		turns: []*llm.Turn{
			{Content: "part1-", FinishReason: "max_tokens", Incomplete: true, IncompleteReason: "max_tokens"},
			{Content: "part2", FinishReason: "stop"},
			{ToolCalls: []llm.ToolCall{{ID: "c1", Name: "save_progress", Arguments: "{}"}}, FinishReason: "tool_calls"},
			{Content: "final-ok", FinishReason: "stop"},
		},
	}

	stopCount := 0
	var observedSettling bool
	runner := &Runner{
		Provider:            prov,
		Tools:               reg,
		Cfg:                 config.LLMConfig{Model: "test-model"},
		MaxSteps:            6,
		OutputRecoveryTurns: 2,
		Settling:            true,
		Hooks: &hook.Hooks{
			Stop: func(_ context.Context, req hook.StopRequest) hook.StopDecision {
				stopCount++
				if stopCount == 1 {
					return hook.StopDecision{Continue: true, Context: "call save_progress"}
				}
				return hook.StopDecision{}
			},
			BeforeSettle: func(_ context.Context, req hook.SettleRequest) hook.SettleDecision {
				observedSettling = req.Settling
				return hook.SettleDecision{}
			},
		},
	}

	out, err := runner.Run(context.Background(), "sys", "goal", scope.Scope{})
	if err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if out != "final-ok" {
		t.Fatalf("unexpected final output: %q", out)
	}
	if len(prov.specs) < 3 {
		t.Fatalf("expected >=3 turns, got %d", len(prov.specs))
	}
	// Turn 2 (index 1) is the continuation turn: tools suppressed.
	if len(prov.specs[1]) != 0 {
		t.Fatalf("expected no tools on continuation turn, got %d", len(prov.specs[1]))
	}
	// Turn 3 (index 2) is after Stop forced continuation: tools MUST be restored!
	if len(prov.specs[2]) == 0 {
		t.Fatal("tools were stripped after Stop hook forced continuation following length recovery")
	}
	if !observedSettling {
		t.Fatal("SettleRequest.Settling was false despite Runner.Settling=true")
	}
}

func TestReadMemoInvalidatedAfterCompaction(t *testing.T) {
	reg := tool.NewRegistry()
	rd := &countingReadTool{name: "read_blob"}
	reg.Register(rd)

	prov := &scriptedProvider{
		turns: []*llm.Turn{
			{ToolCalls: []llm.ToolCall{{ID: "c1", Name: "read_blob", Arguments: "{}"}}, FinishReason: "tool_calls"},
			{ToolCalls: []llm.ToolCall{{ID: "c2", Name: "read_blob", Arguments: "{}"}}, FinishReason: "tool_calls"},
			{Content: "done", FinishReason: "stop"},
		},
	}

	runner := &Runner{
		Provider:     prov,
		Tools:        reg,
		Cfg:          config.LLMConfig{Model: "test-model"},
		MaxSteps:        5,
		MaxContextChars: 400, // forces compaction between turns so c1 output is evicted
	}

	if _, err := runner.Run(context.Background(), "sys", "goal", scope.Scope{}); err != nil {
		t.Fatalf("Run failed: %v", err)
	}
	if got := rd.calls.Load(); got != 2 {
		t.Fatalf("expected read_blob to execute twice after compaction invalidated readMemo, got %d", got)
	}
}

func TestContextViewCompressesHistoricalThinkingTurns(t *testing.T) {
	s, err := contextview.New(t.TempDir(), "thinking-session")
	if err != nil {
		t.Fatal(err)
	}
	msgs := []llm.ChatMessage{{Role: "system", Content: "sys"}}
	for i := 0; i < 12; i++ {
		msgs = append(msgs,
			llm.UserText(fmt.Sprintf("turn-%d %s", i, strings.Repeat("u", 200))),
			llm.ChatMessage{
				Role:    "assistant",
				Content: fmt.Sprintf("ans-%d %s", i, strings.Repeat("a", 300)),
				Protocol: &llm.ProtocolState{
					Format: "anthropic",
					Items:  []json.RawMessage{json.RawMessage(`{"type":"thinking","thinking":"deep","signature":"sig-123"}`)},
				},
			},
		)
	}
	view, err := s.View(msgs, 4000)
	if err != nil {
		t.Fatalf("expected historical thinking turns to compress cleanly under emergency budget, got: %v", err)
	}
	if len(view) >= len(msgs) {
		t.Fatalf("expected emergency compaction to reduce message count: before=%d after=%d", len(msgs), len(view))
	}
}

func TestEmptyTurnRetriesRecoverThinkingOnlyNormalStopWithoutRetryingPolicyStop(t *testing.T) {
	t.Run("recovers thinking-only normal end_turn without replaying empty assistant", func(t *testing.T) {
		prov := &scriptedProvider{
			turns: []*llm.Turn{
				{
					Content:      "",
					FinishReason: "end_turn",
					Protocol: &llm.ProtocolState{
						Format: "anthropic",
						Items:  []json.RawMessage{json.RawMessage(`{"type":"thinking","thinking":"internal reasoning"}`)},
					},
				},
				{
					Content:      "real answer",
					FinishReason: "stop",
				},
			},
		}
		var settleCalls int
		var sawEmptyRecovery bool
		runner := &Runner{
			Provider:         prov,
			Tools:            tool.NewRegistry(),
			Cfg:              config.LLMConfig{Model: "test-model"},
			MaxSteps:         5,
			EmptyTurnRetries: 2,
			Emit: func(s Step) {
				if s.Kind == StepRecovery && s.Outcome == "empty_turn" {
					sawEmptyRecovery = true
				}
			},
			Hooks: &hook.Hooks{
				BeforeSettle: func(_ context.Context, req hook.SettleRequest) hook.SettleDecision {
					settleCalls++
					if req.Final == "" {
						t.Errorf("BeforeSettle must not run on an empty thinking-only turn")
					}
					return hook.SettleDecision{}
				},
			},
		}

		out, err := runner.Run(context.Background(), "sys", "goal", scope.Scope{})
		if err != nil {
			t.Fatalf("Run failed: %v", err)
		}
		if out != "real answer" {
			t.Fatalf("expected recovered answer, got %q", out)
		}
		if prov.calls != 2 {
			t.Fatalf("expected 2 LLM calls, got %d", prov.calls)
		}
		if settleCalls != 1 {
			t.Fatalf("expected BeforeSettle once on non-empty final answer, got %d", settleCalls)
		}
		if !sawEmptyRecovery {
			t.Fatal("expected StepRecovery(empty_turn) trace step")
		}
		if len(prov.messages) < 2 {
			t.Fatalf("expected captured messages for turn 2, got %d", len(prov.messages))
		}
		for _, m := range prov.messages[1] {
			if m.Role == "assistant" && m.Protocol != nil {
				t.Fatalf("thinking-only assistant block must not be replayed on empty-turn retry: %+v", m)
			}
		}
		last := prov.messages[1][len(prov.messages[1])-1]
		if last.Role != "user" || strings.TrimSpace(last.Content) == "" {
			t.Fatalf("expected non-empty user recovery nudge as last message, got %+v", last)
		}
	})

	t.Run("does not retry upstream refusal policy stop", func(t *testing.T) {
		prov := &scriptedProvider{
			turns: []*llm.Turn{
				{
					Content:          "",
					FinishReason:     "refusal",
					Incomplete:       true,
					IncompleteReason: "refusal",
				},
				{
					Content:      "should not be reached",
					FinishReason: "stop",
				},
			},
		}
		runner := &Runner{
			Provider:         prov,
			Tools:            tool.NewRegistry(),
			Cfg:              config.LLMConfig{Model: "test-model"},
			MaxSteps:         5,
			EmptyTurnRetries: 2,
		}
		_, err := runner.Run(context.Background(), "sys", "goal", scope.Scope{})
		if err == nil {
			t.Fatal("expected error on refusal turn")
		}
		if prov.calls != 1 {
			t.Fatalf("refusal stop must not be retried, got %d calls", prov.calls)
		}
	})
}

func TestEmptyTurnRecoveryRunsBeforeStopHookAndDoesNotPolluteTranscriptOrSwallowControl(t *testing.T) {
	t.Run("empty turn recovery runs before Stop hook", func(t *testing.T) {
		prov := &scriptedProvider{
			turns: []*llm.Turn{
				{Content: "", FinishReason: "end_turn", Protocol: &llm.ProtocolState{Format: "anthropic", Items: []json.RawMessage{json.RawMessage(`{"type":"thinking","thinking":"hmm"}`)}}},
				{Content: "recovered-before-stop", FinishReason: "stop"},
			},
		}
		stopCalls := 0
		runner := &Runner{
			Provider:         prov,
			Tools:            tool.NewRegistry(),
			Cfg:              config.LLMConfig{Model: "test-model"},
			MaxSteps:         5,
			EmptyTurnRetries: 1,
			Hooks: &hook.Hooks{
				Stop: func(_ context.Context, req hook.StopRequest) hook.StopDecision {
					stopCalls++
					if req.Final == "" {
						t.Errorf("Stop hook should not be invoked on an empty turn when EmptyTurnRetries is available")
					}
					return hook.StopDecision{}
				},
			},
		}
		out, err := runner.Run(context.Background(), "sys", "goal", scope.Scope{})
		if err != nil || out != "recovered-before-stop" {
			t.Fatalf("expected recovered-before-stop, got out=%q err=%v", out, err)
		}
		if stopCalls != 1 {
			t.Fatalf("expected Stop called once on recovered answer, got %d", stopCalls)
		}
	})

	t.Run("exhausted empty turn does not persist empty assistant or swallow queued follow-up", func(t *testing.T) {
		prov := &scriptedProvider{
			turns: []*llm.Turn{
				{Content: "", FinishReason: "end_turn", Protocol: &llm.ProtocolState{Format: "anthropic", Items: []json.RawMessage{json.RawMessage(`{"type":"thinking","thinking":"only thinking"}`)}}},
				{Content: "should not consume follow-up", FinishReason: "stop"},
			},
		}
		ctrl := NewControlQueue()
		ctrl.FollowUp("queued follow-up")
		var lastCheckpoint []llm.ChatMessage
		runner := &Runner{
			Provider:         prov,
			Tools:            tool.NewRegistry(),
			Cfg:              config.LLMConfig{Model: "test-model"},
			MaxSteps:         5,
			EmptyTurnRetries: 0,
			Control:          ctrl,
			FullCheckpoint: func(msgs []llm.ChatMessage) {
				lastCheckpoint = append([]llm.ChatMessage(nil), msgs...)
			},
		}
		_, err := runner.Run(context.Background(), "sys", "goal", scope.Scope{})
		if err == nil {
			t.Fatal("expected empty final answer error")
		}
		if prov.calls != 1 {
			t.Fatalf("expected 1 LLM call without consuming follow-up, got %d", prov.calls)
		}
		snap := ctrl.Snapshot()
		if len(snap.PendingFollowUp) != 1 || snap.PendingFollowUp[0] != "queued follow-up" {
			t.Fatalf("queued follow-up must remain intact after failed empty turn, got %+v", snap.PendingFollowUp)
		}
		for _, m := range lastCheckpoint {
			if m.Role == "assistant" {
				t.Fatalf("failed empty turn must not persist empty assistant message to checkpoint: %+v", m)
			}
		}
	})
}

type overflowThenOKProvider struct {
	calls int
	sizes []int
}

func (p *overflowThenOKProvider) Complete(_ context.Context, msgs []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
	p.calls++
	total := 0
	for _, m := range msgs {
		total += len(m.Content)
	}
	p.sizes = append(p.sizes, total)
	if p.calls == 1 {
		return nil, llm.FinalModelFailure(fmt.Errorf("anthropic: status 400: prompt is too long: maximum context length exceeded"))
	}
	return &llm.Turn{Content: "compacted-ok", FinishReason: "stop"}, nil
}

func TestReactiveContextOverflowCompactsEvenWhenWrappedAsFinalModelFailure(t *testing.T) {
	prov := &overflowThenOKProvider{}
	seed := []llm.ChatMessage{
		llm.UserText("early " + strings.Repeat("a", 800)),
		{Role: "assistant", Content: "mid " + strings.Repeat("b", 800)},
		llm.UserText("more " + strings.Repeat("c", 800)),
		{Role: "assistant", Content: "reply " + strings.Repeat("d", 800)},
	}
	runner := &Runner{
		Provider:     prov,
		Tools:        tool.NewRegistry(),
		Cfg:          config.LLMConfig{Model: "test-model"},
		MaxSteps:     4,
		SeedMessages: seed,
	}
	out, err := runner.Run(context.Background(), "sys", "final question", scope.Scope{})
	if err != nil {
		t.Fatalf("expected reactive compaction to recover from FinalModelFailure(context overflow), got: %v", err)
	}
	if out != "compacted-ok" || prov.calls != 2 {
		t.Fatalf("expected compacted-ok in 2 calls, got out=%q calls=%d", out, prov.calls)
	}
	if len(prov.sizes) != 2 || prov.sizes[1] >= prov.sizes[0] {
		t.Fatalf("expected compacted second request to shrink: sizes=%v", prov.sizes)
	}
}
