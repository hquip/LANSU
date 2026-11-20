package compaction

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"xbai/llm"
)

// The exported entry point is what the durable session store and the
// interactive /compact command use; it must behave exactly like the runner's
// own compaction: honour the summarizer, fall back to the deterministic
// memory when it fails, and tolerate a nil context or summarizer.
func TestCompactMessagesWithSummarizerExportedUsesSummaryAndFallsBack(t *testing.T) {
	called := 0
	custom := Summarizer(func(ctx context.Context, previous string, dropped []llm.ChatMessage) (string, error) {
		called++
		if ctx == nil {
			t.Fatal("summarizer received a nil context")
		}
		return fmt.Sprintf("custom memory over %d dropped messages", len(dropped)), nil
	})
	compacted, changed := CompactMessagesWithSummarizer(context.Background(), manyTurns(), 500, false, custom)
	if !changed || called != 1 {
		t.Fatalf("custom summarizer: changed=%v called=%d", changed, called)
	}
	if _, memory := findMemory(t, compacted); !strings.Contains(memory, "custom memory over") {
		t.Fatalf("working memory did not come from the summarizer: %q", memory)
	}

	failing := Summarizer(func(context.Context, string, []llm.ChatMessage) (string, error) {
		return "", errors.New("provider unavailable")
	})
	compacted, changed = CompactMessagesWithSummarizer(context.Background(), manyTurns(), 500, false, failing)
	if !changed {
		t.Fatal("a failing summarizer must not prevent compaction")
	}
	if _, memory := findMemory(t, compacted); strings.TrimSpace(memory) == "" {
		t.Fatal("deterministic fallback left the working memory empty")
	}

	var nilCtx context.Context
	compacted, changed = CompactMessagesWithSummarizer(nilCtx, manyTurns(), 500, false, nil)
	if !changed {
		t.Fatal("nil context and nil summarizer must still compact deterministically")
	}
	findMemory(t, compacted)

	small := []llm.ChatMessage{{Role: "system", Content: "frame"}, {Role: "user", Content: "goal"}}
	if _, changed := CompactMessagesWithSummarizer(context.Background(), small, 500, false, custom); changed {
		t.Fatal("a transcript within budget must be left alone")
	}
}

// Front-ends parse the runner's compaction notice back with fmt.Sscanf; the
// format must round-trip every figure so the interactive gauge can be refreshed
// from it.
func TestCompactionNoticeFormatRoundTrips(t *testing.T) {
	text := fmt.Sprintf(CompactionNoticeFormat, 118000, 52000, 90, 31, 3200)
	var before, after, msgBefore, msgAfter, memory int
	n, err := fmt.Sscanf(text, CompactionNoticeFormat, &before, &after, &msgBefore, &msgAfter, &memory)
	if err != nil || n != 5 {
		t.Fatalf("Sscanf(%q): n=%d err=%v", text, n, err)
	}
	if before != 118000 || after != 52000 || msgBefore != 90 || msgAfter != 31 || memory != 3200 {
		t.Fatalf("parsed values drifted: %d %d %d %d %d", before, after, msgBefore, msgAfter, memory)
	}
}
