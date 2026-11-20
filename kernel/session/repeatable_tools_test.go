package session_test

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"

	"xbai/llm"
	"xbai/session"
	"xbai/tool"
)

func TestRepeatedWaitCanReachCompletionWithoutDisablingOtherLoopLimits(t *testing.T) {
	for _, tc := range []struct {
		name, toolName string
		allow          []string
		maxTurns       int
		wantCalls      int
		wantReason     session.TerminalReason
	}{
		{"long_poll_completes", "wait_agent_result", []string{"wait_agent_result"}, 6, 5, session.ReasonCompleted},
		{"default_limit_remains", "wait_agent_result", nil, 6, 3, session.ReasonCompleted},
		{"other_tool_keeps_limit", "read_status", []string{"wait_agent_result"}, 6, 3, session.ReasonCompleted},
		{"wait_keeps_turn_budget", "wait_agent_result", []string{"wait_agent_result"}, 2, 2, session.ReasonMaxTurns},
	} {
		t.Run(tc.name, func(t *testing.T) {
			modelCalls, toolCalls := 0, 0
			p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
				modelCalls++
				if modelCalls <= 5 {
					return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: fmt.Sprint(modelCalls), Name: tc.toolName, Input: json.RawMessage(`{"job":1}`)}}), "tool_use", llm.TokenUsage{}, nil
				}
				return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("collected")}), "end_turn", llm.TokenUsage{}, nil
			}}
			wait := tool.Define(tool.Definition{Name: tc.toolName, Schema: map[string]any{"type": "object", "properties": map[string]any{"job": map[string]any{"type": "integer"}}}, ReadOnly: func(json.RawMessage) bool { return true }, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
				toolCalls++
				if toolCalls == 5 {
					return tool.Text("completed"), nil
				}
				return tool.Text("running"), nil
			}})
			s := session.NewSession(session.Options{Provider: p, Tools: []tool.Tool{wait}, RepeatableTools: tc.allow, NonStreaming: true, MaxTurns: tc.maxTurns, DisableBackgroundTasks: true})
			defer s.Close()
			var terminal *session.Terminal
			for event, err := range s.Prompt(context.Background(), "wait until collected") {
				if err != nil {
					t.Fatal(err)
				}
				if event.Kind == session.KindResult {
					terminal = event.Terminal
				}
			}
			if toolCalls != tc.wantCalls {
				t.Fatalf("executed %d identical waits, want %d", toolCalls, tc.wantCalls)
			}
			if terminal == nil || terminal.Reason != tc.wantReason {
				t.Fatalf("terminal=%#v, want %s", terminal, tc.wantReason)
			}
		})
	}
}
