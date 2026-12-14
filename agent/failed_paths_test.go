package agent

import (
	"strings"
	"testing"

	"xbai/llm"
)

func TestExtractFailedPathsDistillsErrorToolResults(t *testing.T) {
	t.Parallel()
	msgs := []llm.ChatMessage{
		{
			Role: llm.RoleAssistant,
			ToolCalls: []llm.ToolCall{
				{ID: "c1", Name: "Bash", Arguments: `{"cmd":"curl /admin"}`},
				{ID: "c2", Name: "HTTPProbe", Arguments: `{"url":"/export"}`},
			},
		},
		llm.FromParts(llm.RoleUser, []llm.Part{
			llm.ToolResultText("c1", "error: connection refused on port 8443", true),
			llm.ToolResultText("c2", "ok: 200 fetched", false),
		}),
	}
	got := ExtractFailedPaths(msgs, 6)
	if len(got) != 1 {
		t.Fatalf("expected 1 dead end (only the error result), got %d: %v", len(got), got)
	}
	if !strings.Contains(got[0], "Bash") || !strings.Contains(got[0], "connection refused") {
		t.Fatalf("dead end missing tool name/detail: %q", got[0])
	}
}

func TestExtractFailedPathsDedupsAndCaps(t *testing.T) {
	t.Parallel()
	var msgs []llm.ChatMessage
	for i := 0; i < 5; i++ {
		msgs = append(msgs,
			llm.ChatMessage{Role: llm.RoleAssistant, ToolCalls: []llm.ToolCall{{ID: "x", Name: "Bash"}}},
			llm.FromParts(llm.RoleUser, []llm.Part{llm.ToolResultText("x", "error: 403 forbidden", true)}),
		)
	}
	if got := ExtractFailedPaths(msgs, 6); len(got) != 1 {
		t.Fatalf("identical dead ends should dedup to 1, got %d: %v", len(got), got)
	}
	if got := ExtractFailedPaths(msgs, 0); got != nil {
		t.Fatalf("max=0 should yield nil, got %v", got)
	}
}

func TestRecordFailedPathsMergesDedupsAndBounds(t *testing.T) {
	t.Parallel()
	r := &investigationRun{failedPaths: []string{"a"}}
	r.recordFailedPaths([]string{"a", "b", " ", "b", "c"})
	if strings.Join(r.failedPaths, "|") != "a|b|c" {
		t.Fatalf("expected a|b|c, got %v", r.failedPaths)
	}
	many := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		many = append(many, string(rune('A'+i)))
	}
	r.recordFailedPaths(many)
	if len(r.failedPaths) > 8 {
		t.Fatalf("failed paths should be capped at 8, got %d", len(r.failedPaths))
	}
}

func TestClipFailedPathsTruncatesAndCaps(t *testing.T) {
	t.Parallel()
	long := strings.Repeat("x", 300)
	out := clipFailedPaths([]string{long, "  ", "short"}, 6)
	if len(out) != 2 {
		t.Fatalf("blank entries should be dropped, got %d: %v", len(out), out)
	}
	if r := []rune(out[0]); len(r) != 181 || !strings.HasSuffix(out[0], "…") {
		t.Fatalf("long entry should be clipped to 180 runes + ellipsis, got %d runes", len([]rune(out[0])))
	}
	if got := clipFailedPaths([]string{"a", "b", "c"}, 2); len(got) != 2 {
		t.Fatalf("cap not applied: %v", got)
	}
}
