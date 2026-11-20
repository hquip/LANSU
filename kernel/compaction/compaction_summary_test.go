package compaction

import (
	"fmt"
	"strings"
	"testing"

	"xbai/llm"
)

func manyTurns() []llm.ChatMessage {
	msgs := []llm.ChatMessage{{Role: "system", Content: "system frame"}}
	for i := 0; i < 50; i++ {
		msgs = append(msgs, llm.ChatMessage{Role: "user", Content: fmt.Sprintf("message number %d with some padding text to add weight", i)})
	}
	return msgs
}

// findMemory returns the index and body of the single working-memory message.
func findMemory(t *testing.T, messages []llm.ChatMessage) (int, string) {
	t.Helper()
	index := -1
	body := ""
	for i, message := range messages {
		if !isMemoryMessage(message) {
			continue
		}
		if index >= 0 {
			t.Fatalf("more than one working-memory message: %#v", messages)
		}
		index = i
		body = memoryBody(message.Content)
	}
	if index < 0 {
		t.Fatalf("working-memory message missing: %#v", messages)
	}
	return index, body
}

func TestCompactMessagesWithSummarizer(t *testing.T) {
	called := false
	summarize := func(previous string, dropped []llm.ChatMessage) string {
		called = true
		if previous != "" {
			t.Errorf("first compaction must start from an empty memory, got %q", previous)
		}
		if len(dropped) == 0 {
			t.Error("summarizer received no dropped messages")
		}
		return "CUSTOM LLM SUMMARY"
	}
	out, changed := compactMessagesWith(manyTurns(), 500, false, summarize)
	if !changed {
		t.Fatal("expected compaction to change the transcript")
	}
	if !called {
		t.Fatal("summarizer was not invoked")
	}
	if out[0].Role != "system" || out[0].Content != "system frame" {
		t.Fatalf("system frame must stay pinned and untouched: %#v", out[0])
	}
	index, memory := findMemory(t, out)
	if index != 2 {
		t.Fatalf("working memory must follow the pinned goal, found at %d: %#v", index, out)
	}
	if memory != "CUSTOM LLM SUMMARY" {
		t.Fatalf("memory = %q", memory)
	}
	if messageChars(out) > 500 {
		t.Fatalf("compacted transcript exceeds budget: %d", messageChars(out))
	}
}

func TestCompactMessagesWithSummarizerFallback(t *testing.T) {
	// A summarizer that returns empty must fall back to the deterministic path.
	out, changed := compactMessagesWith(manyTurns(), 500, false, func(string, []llm.ChatMessage) string { return "" })
	if !changed {
		t.Fatal("expected compaction to change the transcript")
	}
	_, memory := findMemory(t, out)
	if !strings.Contains(memory, "- user: message number") {
		t.Fatalf("expected deterministic memory, got %q", memory)
	}
}

func TestCompactMessagesNilSummarizerUnchangedBehavior(t *testing.T) {
	// The exported wrapper keeps the deterministic behavior.
	out, changed := CompactMessages(manyTurns(), 500, false)
	if !changed {
		t.Fatal("expected compaction to change the transcript")
	}
	_, memory := findMemory(t, out)
	if !strings.Contains(memory, "- user: message number") {
		t.Fatalf("expected deterministic memory, got %q", memory)
	}
	if out[1].Role != "user" || !strings.HasPrefix(out[1].Content, "message number 0 ") {
		t.Fatalf("first user message must stay pinned as the goal: %#v", out[1])
	}
}
