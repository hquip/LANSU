package hook

import (
	"context"
	"strings"
	"testing"

	"xbai/llm"
)

func TestToolResultMicroCompactorAgesOldOutputsAndPreservesRecent(t *testing.T) {
	reg := NewExtensionRegistry()
	if err := reg.AddInterceptor(NewToolResultMicroCompactor(MicroCompactOptions{
		KeepRecentTools:  2,
		MinCollapseBytes: 300,
		StubHeadBytes:    80,
		Stride:           2,
	})); err != nil {
		t.Fatal(err)
	}
	h := reg.BuildHooks()

	bigBody := "HTTP/1.1 500 Internal Server Error\n" +
		strings.Repeat("padding-html-body-line\n", 25) +
		"SQLSTATE[42601]: syntax error near id\n" +
		"full output saved to cmd-output/tc_1.txt\n"

	msgs := []llm.ChatMessage{
		llm.UserText("start"),
		{Role: llm.RoleTool, ToolCallID: "tc_1", Content: bigBody},
		{Role: llm.RoleTool, ToolCallID: "tc_2", Content: bigBody},
		{Role: llm.RoleTool, ToolCallID: "tc_3", Content: "recent-3 " + bigBody},
		{Role: llm.RoleTool, ToolCallID: "tc_4", Content: "recent-4 " + bigBody},
	}

	rewritten := h.RunRewriteModelMessages(context.Background(), 5, msgs)

	// Older 2 tool results collapsed to compact stubs preserving key lines + spill pointer
	for _, idx := range []int{1, 2} {
		got := rewritten[idx].Content
		if len(got) >= len(bigBody) {
			t.Fatalf("msg[%d] should have been compacted (%d >= %d)", idx, len(got), len(bigBody))
		}
		if !strings.Contains(got, "[micro-compacted:") || !strings.Contains(got, "SQLSTATE[42601]") || !strings.Contains(got, "cmd-output/tc_1.txt") {
			t.Fatalf("msg[%d] stub lost key signals: %q", idx, got)
		}
	}
	// Newest 2 tool results stay 100% verbatim
	if rewritten[3].Content != msgs[3].Content || rewritten[4].Content != msgs[4].Content {
		t.Fatalf("recent tool results must remain verbatim")
	}

	// Idempotent on second pass
	rewritten2 := h.RunRewriteModelMessages(context.Background(), 6, rewritten)
	if rewritten2[1].Content != rewritten[1].Content {
		t.Fatalf("micro-compaction must be idempotent")
	}
}

func TestToolResultMicroCompactorMinTotalCharsPreservesKVCacheOnShortRuns(t *testing.T) {
	reg := NewExtensionRegistry()
	if err := reg.AddInterceptor(NewToolResultMicroCompactor(MicroCompactOptions{
		KeepRecentTools:  1,
		MinCollapseBytes: 200,
		Stride:           1,
		MinTotalChars:    10000,
	})); err != nil {
		t.Fatal(err)
	}
	h := reg.BuildHooks()
	body := strings.Repeat("a", 500)
	msgs := []llm.ChatMessage{
		llm.UserText("start"),
		{Role: llm.RoleTool, ToolCallID: "tc_1", Content: body},
		{Role: llm.RoleTool, ToolCallID: "tc_2", Content: body},
	}
	got := h.RunRewriteModelMessages(context.Background(), 3, msgs)
	if got[1].Content != body || got[2].Content != body {
		t.Fatal("expected micro-compactor to skip rewriting when total chars < MinTotalChars")
	}
}
