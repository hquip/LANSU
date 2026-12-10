package hook

import (
	"context"
	"strings"
	"testing"

	"xbai/llm"
)

func TestReadOnlyToolResultDeduper(t *testing.T) {
	big := strings.Repeat(`{"node":42,"summary":"observed auth bypass evidence"}`+"\n", 30) // >1KB
	msgs := []llm.ChatMessage{
		{Role: llm.RoleUser, Content: "start"},
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "c1", Name: "node_detail"}}},
		{Role: llm.RoleTool, ToolCallID: "c1", Content: big},
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "c2", Name: "Bash"}}},
		{Role: llm.RoleTool, ToolCallID: "c2", Content: big},
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "c3", Name: "node_detail"}}},
		{Role: llm.RoleTool, ToolCallID: "c3", Content: big},
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "c4", Name: "Bash"}}},
		{Role: llm.RoleTool, ToolCallID: "c4", Content: big},
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "c5", Name: "node_detail"}}},
		{Role: llm.RoleTool, ToolCallID: "c5", Content: "error: " + big},
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "c6", Name: "node_detail"}}},
		{Role: llm.RoleTool, ToolCallID: "c6", Content: "error: " + big},
	}

	ic := NewReadOnlyToolResultDeduper(ReadOnlyDedupOptions{MinBytes: 512})
	got := ic.RewriteModelMessages(context.Background(), 1, msgs)

	// Earliest read-only copy stays verbatim (preserves KV prefix cache!).
	if got[2].Content != big {
		t.Fatal("earliest verbatim copy must remain untouched")
	}
	// Duplicate read-only copy c3 collapses to a compact reference to c1.
	if !strings.Contains(got[6].Content, "[deduped: identical to earlier node_detail (c1,") {
		t.Fatalf("expected c3 to dedup against c1, got %q", got[6].Content)
	}
	// Non-read-only tool (Bash) is NEVER folded.
	if got[4].Content != big || got[8].Content != big {
		t.Fatal("non-readonly Bash outputs must never be deduplicated")
	}
	// Error tool results are NEVER folded.
	if got[10].Content != "error: "+big || got[12].Content != "error: "+big {
		t.Fatal("error tool results must never be deduplicated")
	}
	// Original slice was not mutated in place.
	if msgs[6].Content != big {
		t.Fatal("original messages slice must remain immutable")
	}
}

func TestReadOnlyDeduperSkipsMicroCompactedAnchors(t *testing.T) {
	compacted := "head\n[micro-compacted: c1 4000 -> 120 bytes; older turn stubbed]" + strings.Repeat("x", 1200)
	msgs := []llm.ChatMessage{
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "c1", Name: "node_detail"}}},
		{Role: llm.RoleTool, ToolCallID: "c1", Content: compacted},
		{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "c2", Name: "node_detail"}}},
		{Role: llm.RoleTool, ToolCallID: "c2", Content: compacted},
	}
	ic := NewReadOnlyToolResultDeduper(ReadOnlyDedupOptions{MinBytes: 512})
	got := ic.RewriteModelMessages(context.Background(), 1, msgs)
	if strings.Contains(got[3].Content, "[deduped:") {
		t.Fatal("micro-compacted outputs must not serve as verbatim dedup anchors")
	}
}
