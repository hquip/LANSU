package session_test

import (
	"context"
	"encoding/json"
	"testing"

	"xbai/llm"
	session "xbai/session"
	"xbai/tool"
)

func TestRejectedDuplicateCallIDsPreserveNamesAndEmitOneResultEach(t *testing.T) {
	turn, executed := 0, 0
	tools := []tool.Tool{}
	for _, name := range []string{"first", "second"} {
		tools = append(tools, tool.Define(tool.Definition{Name: name, Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
			executed++
			return tool.Text("not reached"), nil
		}}))
	}
	p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		turn++
		if turn == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "duplicate", Name: "first", Input: json.RawMessage(`{}`)}, {Type: llm.BlockToolUse, ID: "duplicate", Name: "second", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("No rejected tool was executed")}), "end_turn", llm.TokenUsage{}, nil
	}}
	conversation := session.NewSession(session.Options{Provider: p, Tools: tools, NonStreaming: true, MaxTurns: 3, DisableBackgroundTasks: true})
	defer conversation.Close()
	ids, names := map[string]bool{}, map[string]bool{}
	for event, err := range conversation.Prompt(t.Context(), "Validate the duplicate batch") {
		if err != nil {
			t.Fatal(err)
		}
		if event.Kind == session.KindToolUse {
			t.Fatal("rejected batch was shown as executed")
		}
		if event.Kind == session.KindToolResult {
			part := event.ToolResult
			if part == nil || part.ToolUseID == "" || part.Name == "" || !part.IsError || ids[part.ToolUseID] {
				t.Fatal("rejected tool result lost identity or was duplicated")
			}
			ids[part.ToolUseID] = true
			names[part.Name] = true
		}
	}
	if executed != 0 || len(ids) != 2 || !names["first"] || !names["second"] {
		t.Fatal("rejected batch identity mismatch", executed, ids, names)
	}
}
