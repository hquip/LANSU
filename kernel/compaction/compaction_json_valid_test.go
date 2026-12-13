package compaction

import (
	"encoding/json"
	"strings"
	"testing"

	"xbai/llm"
)

func TestCompactionKeepsToolArgumentsValidJSONAndNoOrphanedToolResults(t *testing.T) {
	hugeArg, _ := json.Marshal(map[string]any{
		"path":    "big.txt",
		"content": strings.Repeat("A", 5000),
	})
	msgs := []llm.ChatMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "goal"},
		{Role: "assistant", Content: "", ToolCalls: []llm.ToolCall{{ID: "tc_1", Name: "Write", Arguments: string(hugeArg)}}},
		{Role: "tool", ToolCallID: "tc_1", Content: strings.Repeat("ok ", 800)},
	}

	// Medium budget triggers trimRetainedMessages -> arguments must stay valid JSON.
	trimmed := trimRetainedMessages(msgs, 1500, 2)
	for _, m := range trimmed {
		for _, tc := range m.ToolCalls {
			if !json.Valid([]byte(tc.Arguments)) {
				t.Fatalf("trimRetainedMessages produced invalid JSON arguments: %q", tc.Arguments)
			}
		}
	}

	// Extreme budget triggers hardBoundMessages tool-clearing -> must never leave orphaned Role:"tool".
	bounded := hardBoundMessages(msgs, 80, 2)
	callIDs := map[string]bool{}
	for _, m := range bounded {
		for _, tc := range m.ToolCalls {
			if !json.Valid([]byte(tc.Arguments)) {
				t.Fatalf("hardBoundMessages produced invalid JSON arguments: %q", tc.Arguments)
			}
			callIDs[tc.ID] = true
		}
		if m.Role == "tool" && !callIDs[m.ToolCallID] {
			t.Fatalf("hardBoundMessages left orphaned tool result %q: %+v", m.ToolCallID, bounded)
		}
		if m.Role == "assistant" && strings.TrimSpace(m.Content) == "" && len(m.ToolCalls) == 0 {
			t.Fatalf("hardBoundMessages left empty toolless assistant turn: %+v", bounded)
		}
	}
}
