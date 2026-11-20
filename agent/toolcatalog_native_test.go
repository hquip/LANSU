package agent

import (
	"context"
	"encoding/json"
	"iter"
	"testing"
	"xbai/llm"
	"xbai/permission"
	"xbai/session"
	"xbai/tool"
)

type catalogFixtureProvider struct{ damaged bool }

func (p catalogFixtureProvider) Complete(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	calls := []llm.ToolCall{{ID: "first", Name: "probe", Arguments: `{"count":null}`}}
	if p.damaged {
		calls = append(calls, llm.ToolCall{ID: "invalid", Name: "probe", Arguments: `{"count":"bad"}`})
	}
	return llm.ChatMessage{Role: llm.RoleAssistant, ToolCalls: calls}, "tool_use", llm.TokenUsage{}, nil
}
func (p catalogFixtureProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}
func TestNativeCatalogDefaultsPrecedePolicyAndBatchValidation(t *testing.T) {
	for _, damaged := range []bool{false, true} {
		t.Run(map[bool]string{false: "valid-default", true: "invalid-second-call"}[damaged], func(t *testing.T) {
			effects, approvals := 0, 0
			check := func(raw []byte) {
				var input map[string]any
				if json.Unmarshal(raw, &input) != nil || input["count"] != float64(3) {
					t.Errorf("default missing: %s", raw)
				}
			}
			base := tool.Define(tool.Definition{Name: "probe", Execute: func(_ context.Context, input json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
				effects++
				check(input)
				return tool.Text("saved"), nil
			}})
			decorated := DecorateTool(base, "", map[string]any{"type": "object", "required": []string{"count"}, "properties": map[string]any{"count": map[string]any{"type": "integer", "minimum": 1, "default": 3}}})
			s := session.NewSession(session.Options{Provider: catalogFixtureProvider{damaged}, Tools: []tool.Tool{decorated}, NonStreaming: true, PermissionMode: permission.ModeAsk, CanUseTool: func(_ context.Context, _ string, input json.RawMessage, _ permission.PolicyContext) permission.CheckResult {
				approvals++
				check(input)
				return permission.Permit()
			}, MaxTurns: 1, DisableBackgroundTasks: true})
			defer s.Close()
			for range s.Prompt(context.Background(), "go") {
			}
			want := 1
			if damaged {
				want = 0
			}
			if effects != want || approvals != want {
				t.Fatalf("effects=%d approvals=%d want=%d", effects, approvals, want)
			}
		})
	}
}
