package session

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"strings"
	"testing"

	"xbai/harness"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

type spinSessionProvider struct {
	fn func(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error)
}

func (p spinSessionProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	return p.fn(ctx, req)
}
func (p spinSessionProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		msg, stop, usage, err := p.fn(ctx, req)
		if err != nil {
			yield(llm.StreamEvent{}, err)
			return
		}
		if msg.Content != "" {
			yield(llm.StreamEvent{Type: llm.SETextDelta, Text: msg.Content}, nil)
		}
		yield(llm.StreamEvent{Type: llm.SEMessageDelta, StopReason: stop, Usage: usage}, nil)
	}
}

type alwaysBlockStopHook struct{}

func (alwaysBlockStopHook) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (alwaysBlockStopHook) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (alwaysBlockStopHook) Stop(context.Context, []llm.ChatMessage) (bool, []string, string) {
	return false, []string{"must wait"}, ""
}

type blockToolHook struct{}

func (blockToolHook) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return true, "hard blocked", nil
}
func (blockToolHook) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (blockToolHook) Stop(context.Context, []llm.ChatMessage) (bool, []string, string) {
	return false, nil, ""
}

func TestSessionMapsSpinLoopToMaxTurnsSettlementAndStopLoopToPrevented(t *testing.T) {
	// 1. Consecutive blocked tool calls -> ErrSpinLoop -> ReasonMaxTurns + runs Settlement cleanly (err == nil).
	calls := 0
	probe := tool.Define(tool.Definition{
		Name:        "probe_x",
		Description: "probe",
		Schema:      map[string]any{"type": "object"},
		Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
			return tool.Text("ok"), nil
		},
	})
	s1 := NewSession(Options{
		Provider: spinSessionProvider{fn: func(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
			calls++
			if len(req.Messages) > 0 && strings.Contains(req.Messages[len(req.Messages)-1].Content, "WRAPUP_NOW") {
				return llm.ChatMessage{Role: llm.RoleAssistant, Content: "settled summary"}, "end_turn", llm.TokenUsage{}, nil
			}
			return llm.ChatMessage{
				Role: llm.RoleAssistant,
				ToolCalls: []llm.ToolCall{{
					ID:        fmt.Sprintf("call_%d", calls),
					Name:      "probe_x",
					Arguments: fmt.Sprintf(`{"i":%d}`, calls),
				}},
			}, "tool_use", llm.TokenUsage{}, nil
		}},
		Tools:          []tool.Tool{probe},
		Hooks:          blockToolHook{},
		PermissionMode: permission.ModeTrusted,
		WorkingDir:     t.TempDir(),
		NonStreaming:   true,
		MaxTurns:       0, // unlimited -> spin breaker must stop it!
		Settlement:     &Settlement{Prompt: "WRAPUP_NOW", MaxTurns: 2},
	})
	defer s1.Close()

	var term1 *Terminal
	for ev, err := range s1.Prompt(context.Background(), "start") {
		if err != nil {
			t.Fatalf("unexpected stream err: %v", err)
		}
		if ev.Kind == KindResult {
			term1 = ev.Terminal
		}
	}
	if term1 == nil || term1.Reason != ReasonMaxTurns || term1.Err != nil || term1.Text != "settled summary" {
		t.Fatalf("unexpected spin-loop terminal: %+v", term1)
	}
	if calls != 4 { // 3 blocked calls + 1 settlement call
		t.Fatalf("expected 4 calls (3 blocked + 1 settlement), got %d", calls)
	}

	// 2. Infinite Stop-hook text loop -> ErrStopLoop -> ReasonStopHookPrevented with non-nil error.
	stopCalls := 0
	s2 := NewSession(Options{
		Provider: spinSessionProvider{fn: func(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
			stopCalls++
			return llm.ChatMessage{Role: llm.RoleAssistant, Content: "trying to finish"}, "end_turn", llm.TokenUsage{}, nil
		}},
		Hooks:          alwaysBlockStopHook{},
		PermissionMode: permission.ModeTrusted,
		WorkingDir:     t.TempDir(),
		NonStreaming:   true,
		MaxTurns:       0, // unlimited -> stop-loop breaker must stop it!
	})
	defer s2.Close()

	var term2 *Terminal
	for ev, err := range s2.Prompt(context.Background(), "start") {
		if err != nil {
			t.Fatalf("unexpected stream err: %v", err)
		}
		if ev.Kind == KindResult {
			term2 = ev.Terminal
		}
	}
	if term2 == nil || term2.Reason != ReasonStopHookPrevented || !errors.Is(term2.Err, harness.ErrStopLoop) {
		t.Fatalf("expected ReasonStopHookPrevented + ErrStopLoop, got %+v", term2)
	}
	if stopCalls != 4 { // 3 continuations + 4th triggers breaker
		t.Fatalf("expected 4 stop calls before breaker, got %d", stopCalls)
	}
}
