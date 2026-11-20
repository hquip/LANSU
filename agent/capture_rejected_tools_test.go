package agent

import (
	"context"
	"encoding/json"
	"testing"

	"lansu/db"
	"xbai/llm"
	session "xbai/session"
	actool "xbai/tool"
)

func TestCaptureRejectedBatchKeepsToolIdentityWithoutFakeExecutionEvents(t *testing.T) {
	turn, calls := 0, 0
	makeTool := func(name string) actool.Tool {
		return readTool(name, "local fixture", obj(map[string]any{"value": str("required local value")}, "value"), func(context.Context, json.RawMessage) (actool.Result, error) {
			calls++
			return actool.Text("must not run"), nil
		})
	}
	provider := executionPolicyProvider{call: func(llm.CompletionRequest) llm.ChatMessage {
		turn++
		if turn == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "bad-input", Name: "capture_bad", Input: json.RawMessage(`{}`)}, {Type: llm.BlockToolUse, ID: "other-input", Name: "capture_other", Input: json.RawMessage(`{"value":"valid"}`)}})
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Rejected batch was not executed")})
	}}
	results := []db.Activity{}
	toolUses := 0
	_, _, err := captureRun(t.Context(), session.Options{Provider: provider, Tools: []actool.Tool{makeTool("capture_bad"), makeTool("capture_other")}, NonStreaming: true, MaxTurns: 3, WorkingDir: t.TempDir(), DisableBackgroundTasks: true}, "Validate only the tool batch", func(a db.Activity) {
		if a.Kind == "tool_use" {
			toolUses++
		}
		if a.Kind == "tool_result" {
			results = append(results, a)
		}
	})
	if err != nil || calls != 0 || toolUses != 0 || len(results) != 2 {
		t.Fatal("rejected batch emitted fake execution or duplicate results", err, calls, toolUses, len(results))
	}
	wanted := map[string]string{"bad-input": "capture_bad", "other-input": "capture_other"}
	for _, a := range results {
		var meta map[string]any
		_ = json.Unmarshal(a.Metadata, &meta)
		if !a.IsError || a.Tool != wanted[a.ToolUseID] || meta["failure_stage"] != "tool_batch_validation" || meta["execution_started"] != false {
			t.Fatal("pre-execution rejection lost its diagnosis", a.Tool, a.ToolUseID, string(a.Metadata))
		}
	}
}
