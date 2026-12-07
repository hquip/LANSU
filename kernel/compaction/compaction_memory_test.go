package compaction

import (
	"fmt"
	"strings"
	"testing"

	"xbai/llm"
)

// singleTaskTranscript models one autonomous run: a system frame, a single
// user goal, then `rounds` assistant tool rounds with ~300-char results. This
// is the shape that used to defeat compaction, because the whole run counted
// as one "user turn" and was never summarized.
func singleTaskTranscript(rounds int) []llm.ChatMessage {
	messages := []llm.ChatMessage{
		{Role: "system", Content: "system frame: follow the rules"},
		{Role: "user", Content: "GOAL: migrate the billing module and keep the public API stable. CONSTRAINT: never touch payments/legacy.go"},
	}
	for i := 0; i < rounds; i++ {
		id := fmt.Sprintf("call-%02d", i)
		messages = append(messages,
			llm.ChatMessage{Role: "assistant", Content: fmt.Sprintf("thinking about round-%02d", i), ToolCalls: []llm.ToolCall{{ID: id, Name: "read_file", Arguments: fmt.Sprintf(`{"path":"billing/file-%02d.go"}`, i)}}},
			llm.ChatMessage{Role: "tool", ToolCallID: id, Content: fmt.Sprintf("content of round-%02d ", i) + strings.Repeat("x", 300)},
		)
	}
	return messages
}

func TestCompactionPinsGoalAndFoldsOldRoundsOfSingleTask(t *testing.T) {
	messages := singleTaskTranscript(40)
	goal := messages[1].Content
	compacted, changed := CompactMessages(messages, 6000, false)
	if !changed {
		t.Fatal("a long single-turn task was not compacted")
	}
	if got := messageChars(compacted); got > 6000 {
		t.Fatalf("compacted transcript exceeds budget: %d", got)
	}
	if compacted[0].Content != "system frame: follow the rules" {
		t.Fatalf("system frame changed: %#v", compacted[0])
	}
	if compacted[1].Role != "user" || compacted[1].Content != goal {
		t.Fatalf("goal must stay pinned verbatim: %#v", compacted[1])
	}
	index, memory := findMemory(t, compacted)
	if index != 2 {
		t.Fatalf("working memory must directly follow the goal, found at %d", index)
	}
	last := compacted[len(compacted)-1]
	if last.Role != "tool" || !strings.Contains(last.Content, "round-39") || !strings.HasSuffix(last.Content, strings.Repeat("x", 300)) {
		t.Fatalf("newest round must be retained verbatim: %#v", last)
	}

	firstKept := -1
	for i, message := range compacted {
		if message.Role == "assistant" {
			firstKept = i
			break
		}
	}
	if firstKept < 0 {
		t.Fatal("no assistant round retained")
	}
	var round int
	if _, err := fmt.Sscanf(compacted[firstKept].Content, "thinking about round-%02d", &round); err != nil || round == 0 {
		t.Fatalf("expected old rounds to be dropped, first kept = %q (%v)", compacted[firstKept].Content, err)
	}
	if !strings.Contains(memory, fmt.Sprintf("file-%02d.go", round-1)) {
		t.Fatalf("memory must describe the newest dropped round %02d: %q", round-1, memory)
	}
	for i := firstKept; i < len(compacted); i++ {
		if compacted[i].Role == "user" && !isStateReminder(compacted[i]) {
			t.Fatalf("unexpected user message inside the retained window: %#v", compacted[i])
		}
	}
}

func TestCompactionMergesWorkingMemoryIncrementally(t *testing.T) {
	var previousSeen []string
	summarize := func(previous string, dropped []llm.ChatMessage) string {
		previousSeen = append(previousSeen, previous)
		newest := ""
		for _, message := range dropped {
			if message.Role == "assistant" {
				newest = message.Content
			}
		}
		return strings.TrimSpace(previous + "\n- merged: " + newest)
	}
	first, changed := compactMessagesWith(singleTaskTranscript(40), 6000, false, summarize)
	if !changed {
		t.Fatal("first compaction did not happen")
	}
	_, firstMemory := findMemory(t, first)

	// The task continues: twenty more rounds land on the compacted transcript.
	continued := append(cloneChatMessages(first), singleTaskTranscript(60)[2+2*40:]...)
	second, changed := compactMessagesWith(continued, 6000, false, summarize)
	if !changed {
		t.Fatal("second compaction did not happen")
	}
	if len(previousSeen) != 2 || previousSeen[0] != "" || previousSeen[1] != firstMemory {
		t.Fatalf("summarizer must receive the previous memory: %#v (first memory %q)", previousSeen, firstMemory)
	}
	_, secondMemory := findMemory(t, second)
	if !strings.HasPrefix(secondMemory, firstMemory) || strings.Count(secondMemory, "- merged:") != 2 {
		t.Fatalf("memory must be merged incrementally, not stacked or reset:\nfirst=%q\nsecond=%q", firstMemory, secondMemory)
	}
	if second[1].Content != first[1].Content {
		t.Fatalf("goal drifted across compactions: %#v", second[1])
	}
}

func TestCompactionProtectsLatestUserMessage(t *testing.T) {
	messages := singleTaskTranscript(30)
	messages = append(messages, llm.ChatMessage{Role: "user", Content: "FOLLOW-UP: also rename the config key"})
	messages = append(messages, singleTaskTranscript(45)[2+2*30:]...)
	compacted, _ := CompactMessages(messages, 4000, false)
	found := false
	for _, message := range compacted {
		if message.Role == "user" && strings.Contains(message.Content, "FOLLOW-UP") {
			found = true
		}
	}
	if !found {
		t.Fatalf("latest user request must never be dropped: %#v", compacted)
	}
	if compacted[1].Content != messages[1].Content {
		t.Fatalf("original goal must stay pinned: %#v", compacted[1])
	}
	if got := messageChars(compacted); got > 4000 {
		t.Fatalf("compacted transcript exceeds budget: %d", got)
	}
}

func TestDeterministicMemoryPrefersNewestRounds(t *testing.T) {
	layout := splitCompactionLayout(singleTaskTranscript(30))
	if layout.goal == nil || len(layout.frame) != 1 || len(layout.units) != 30 {
		t.Fatalf("unexpected layout: goal=%v frame=%d units=%d", layout.goal != nil, len(layout.frame), len(layout.units))
	}
	lines := extractCompactionFacts(layout.units, 600)
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "file-29.go") {
		t.Fatalf("newest round missing from facts: %q", joined)
	}
	if strings.Contains(joined, "file-00.go") {
		t.Fatalf("oldest round should be the one omitted under a tight budget: %q", joined)
	}
	if len(lines) == 0 || !isOmissionNote(lines[0]) {
		t.Fatalf("omitted rounds must be announced first: %q", joined)
	}
	if !strings.Contains(joined, "path=billing/file-29.go") {
		t.Fatalf("tool arguments must be reduced to recall anchors: %q", joined)
	}
}

func TestDeterministicMemoryFlagsFailuresAndDeduplicates(t *testing.T) {
	unit := []llm.ChatMessage{
		{Role: "assistant", Content: "run tests", ToolCalls: []llm.ToolCall{{ID: "c1", Name: "bash", Arguments: `{"command":"go test ./..."}`}}},
		{Role: "tool", ToolCallID: "c1", Content: "error: exit status 1\n--- FAIL: TestX"},
	}
	merged := mergeDeterministicMemory("- assistant: run tests\n- kept fact", [][]llm.ChatMessage{unit})
	if strings.Count(merged, "- assistant: run tests") != 1 {
		t.Fatalf("duplicate lines must collapse: %q", merged)
	}
	if !strings.Contains(merged, "- kept fact") || !strings.Contains(merged, "FAILED bash result: error: exit status 1") || !strings.Contains(merged, "command=go test ./...") {
		t.Fatalf("merged memory = %q", merged)
	}
}

func TestClampMemoryDropsOldestLinesFirst(t *testing.T) {
	oldest := "- old fact: " + strings.Repeat("o", 40)
	middle := "- middle fact: " + strings.Repeat("m", 40)
	newest := "- newest fact: " + strings.Repeat("n", 40)
	memory := oldest + "\n" + middle + "\n" + newest
	limit := len(trimmedMemoryNote) + 1 + len(middle) + 1 + len(newest)
	clamped := clampMemory(memory, limit)
	if len(clamped) > limit {
		t.Fatalf("clamped memory exceeds limit: %d > %d", len(clamped), limit)
	}
	if !strings.HasPrefix(clamped, trimmedMemoryNote) || strings.Contains(clamped, "old fact") || !strings.Contains(clamped, middle) || !strings.Contains(clamped, newest) {
		t.Fatalf("clamped = %q", clamped)
	}
	if clampMemory(memory, 1000) != memory {
		t.Fatal("memory within limit must be untouched")
	}
	if got := clampMemory(newest, 30); !strings.HasPrefix(got, trimmedMemoryNote) || len(got) > 30 {
		t.Fatalf("a single oversized line must be cut, got %q", got)
	}
}

func TestHardBoundTrimsPinnedMessagesLast(t *testing.T) {
	messages := []llm.ChatMessage{
		{Role: "system", Content: strings.Repeat("r", 200)},
		{Role: "user", Content: strings.Repeat("g", 200)},
		{Role: "system", Content: compactMemoryMarker + "\n" + strings.Repeat("m", 200)},
		{Role: "assistant", Content: strings.Repeat("a", 2000)},
	}
	out := hardBoundMessages(messages, 900, 3)
	if messageChars(out) > 900 {
		t.Fatalf("over budget: %d", messageChars(out))
	}
	for i := 0; i < 3; i++ {
		if out[i].Content != messages[i].Content {
			t.Fatalf("pinned message %d was trimmed before the round: %#v", i, out[i])
		}
	}
	if len(out) != 4 || len(out[3].Content) != 900-200-200-len(messages[2].Content) {
		t.Fatalf("round was not trimmed to the remaining budget: %#v", out)
	}

	// When the pinned messages alone exceed the budget, the working memory
	// shrinks before the goal and the system frame stays untouched.
	tight := hardBoundMessages(messages, 500, 3)
	if messageChars(tight) > 500 {
		t.Fatalf("over budget: %d", messageChars(tight))
	}
	if tight[0].Content != messages[0].Content || tight[1].Content != messages[1].Content {
		t.Fatalf("system frame and goal must be the last to give: %#v", tight[:2])
	}
	if len(tight[2].Content) >= len(messages[2].Content) {
		t.Fatalf("working memory was not trimmed: %d", len(tight[2].Content))
	}
}

func TestCompactionWithinBudgetLeavesRecentToolOutputIntact(t *testing.T) {
	// More than compactThreshold messages but well within the budget: nothing
	// may be clamped or dropped. The previous implementation truncated every
	// older tool result to 800 chars here, which silently lost detail.
	messages := singleTaskTranscript(30)
	compacted, changed := CompactMessages(messages, 200000, false)
	if changed {
		t.Fatalf("transcript within budget must not change: %#v", compacted)
	}
	if !messagesEqual(messages, compacted) {
		t.Fatal("compacted transcript differs from the input")
	}
}

func TestCompactionHysteresisLeavesCacheHeadroom(t *testing.T) {
	// Build a realistic ~65K-char transcript over a 60K-char budget (>= 24K so
	// low-watermark hysteresis engages). Compaction must fold down to <= 65% of
	// budget so the next several turns append cleanly without re-compacting and
	// invalidating the provider's prompt KV cache on every turn.
	messages := []llm.ChatMessage{
		{Role: "system", Content: "system frame"},
		{Role: "user", Content: "GOAL: test hysteresis"},
	}
	for i := 0; i < 32; i++ {
		id := fmt.Sprintf("hcall-%02d", i)
		messages = append(messages,
			llm.ChatMessage{Role: "assistant", Content: fmt.Sprintf("step %02d", i), ToolCalls: []llm.ToolCall{{ID: id, Name: "traffic_get", Arguments: fmt.Sprintf(`{"id":"r-%02d"}`, i)}}},
			llm.ChatMessage{Role: "tool", ToolCallID: id, Content: fmt.Sprintf("payload-%02d ", i) + strings.Repeat("a", 2000)},
		)
	}
	const budget = 60000
	compacted, changed := CompactMessages(messages, budget, false)
	if !changed {
		t.Fatal("expected over-budget transcript to compact")
	}
	after := messageChars(compacted)
	if after > budget*70/100 {
		t.Fatalf("hysteresis did not reclaim headroom: after=%d, budget=%d", after, budget)
	}
	// Appending 5 more 2K tool rounds must remain under budget with zero re-compaction.
	grown := cloneChatMessages(compacted)
	for i := 32; i < 37; i++ {
		id := fmt.Sprintf("hcall-%02d", i)
		grown = append(grown,
			llm.ChatMessage{Role: "assistant", Content: fmt.Sprintf("step %02d", i), ToolCalls: []llm.ToolCall{{ID: id, Name: "traffic_get", Arguments: fmt.Sprintf(`{"id":"r-%02d"}`, i)}}},
			llm.ChatMessage{Role: "tool", ToolCallID: id, Content: fmt.Sprintf("payload-%02d ", i) + strings.Repeat("b", 2000)},
		)
		next, reCompacted := CompactMessages(grown, budget, false)
		if reCompacted {
			t.Fatalf("turn %d re-compacted prematurely (chars=%d, budget=%d)", i, messageChars(grown), budget)
		}
		grown = next
	}
}
