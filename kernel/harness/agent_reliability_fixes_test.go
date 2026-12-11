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
	turns []*llm.Turn
	calls int
	specs [][]llm.ToolSpec
}

func (p *scriptedProvider) Complete(_ context.Context, _ []llm.ChatMessage, tools []llm.ToolSpec) (*llm.Turn, error) {
	p.specs = append(p.specs, append([]llm.ToolSpec(nil), tools...))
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
