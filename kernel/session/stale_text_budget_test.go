package session_test

import (
	"context"
	"encoding/json"
	"testing"

	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	"xbai/tool"
)

func TestBudgetExhaustionDoesNotLeakStalePreToolCommentary(t *testing.T) {
	probe := tool.Define(tool.Definition{
		Name:        "noop_probe",
		Description: "test probe",
		Schema:      map[string]any{"type": "object"},
		Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
			return tool.Text("probe ok"), nil
		},
	})

	t.Run("no_settlement_clears_stale_text", func(t *testing.T) {
		calls := 0
		p := cancelAwareProvider{call: func(_ context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
			calls++
			if calls == 1 {
				return llm.FromContent(llm.RoleAssistant, []llm.Part{
					llm.TextBlock("stale pre-tool commentary from turn 1"),
					{Type: llm.BlockToolUse, ID: "tu_1", Name: "noop_probe", Input: json.RawMessage(`{}`)},
				}), "tool_use", llm.TokenUsage{}, nil
			}
			return llm.FromContent(llm.RoleAssistant, []llm.Part{
				{Type: llm.BlockToolUse, ID: "tu_2", Name: "noop_probe", Input: json.RawMessage(`{}`)},
			}), "tool_use", llm.TokenUsage{}, nil
		}}

		s := session.NewSession(session.Options{
			Provider:               p,
			NonStreaming:           true,
			Tools:                  []tool.Tool{probe},
			PermissionMode:         permission.ModeTrusted,
			MaxTurns:               2,
			DisableBackgroundTasks: true,
		})
		defer s.Close()

		var term *session.Terminal
		for ev, err := range s.Prompt(t.Context(), "go") {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Terminal != nil {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != session.ReasonMaxTurns {
			t.Fatalf("expected ReasonMaxTurns terminal, got %+v", term)
		}
		if term.Text != "" {
			t.Fatalf("stale pre-tool commentary leaked into Terminal.Text: %q", term.Text)
		}
	})

	t.Run("fresh_settlement_summary_preserved", func(t *testing.T) {
		calls := 0
		p := cancelAwareProvider{call: func(_ context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
			calls++
			if calls == 1 {
				return llm.FromContent(llm.RoleAssistant, []llm.Part{
					llm.TextBlock("stale pre-tool commentary from turn 1"),
					{Type: llm.BlockToolUse, ID: "tu_1", Name: "noop_probe", Input: json.RawMessage(`{}`)},
				}), "tool_use", llm.TokenUsage{}, nil
			}
			return llm.FromContent(llm.RoleAssistant, []llm.Part{
				llm.TextBlock("fresh settlement summary"),
			}), "end_turn", llm.TokenUsage{}, nil
		}}

		s := session.NewSession(session.Options{
			Provider:               p,
			NonStreaming:           true,
			Tools:                  []tool.Tool{probe},
			PermissionMode:         permission.ModeTrusted,
			MaxTurns:               1,
			Settlement:             &session.Settlement{Prompt: "wrap up now", MaxTurns: 2},
			DisableBackgroundTasks: true,
		})
		defer s.Close()

		var term *session.Terminal
		for ev, err := range s.Prompt(t.Context(), "go") {
			if err != nil {
				t.Fatal(err)
			}
			if ev.Terminal != nil {
				term = ev.Terminal
			}
		}
		if term == nil || term.Reason != session.ReasonMaxTurns || term.Text != "fresh settlement summary" {
			t.Fatalf("expected fresh settlement summary, got %+v", term)
		}
	})
}
