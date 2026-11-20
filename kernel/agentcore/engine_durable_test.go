package agentcore

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"xbai/config"
	agentloop "xbai/harness"
	"xbai/llm"
)

// longToolTranscript builds a realistic transcript: a system frame, the
// original goal, rounds of assistant tool calls with their results, and a final
// answer. payload sizes each tool result so the total can exceed a budget.
func longToolTranscript(rounds, payload int) []llm.ChatMessage {
	transcript := []llm.ChatMessage{
		{Role: "system", Content: "frame"},
		{Role: "user", Content: "audit the ledger goal"},
	}
	for i := 0; i < rounds; i++ {
		id := fmt.Sprintf("call-%03d", i)
		transcript = append(transcript,
			llm.ChatMessage{Role: "assistant", Content: fmt.Sprintf("round-%03d", i), ToolCalls: []llm.ToolCall{{ID: id, Name: "workspace_read_file", Arguments: `{"path":"ledger"}`}}},
			llm.ChatMessage{Role: "tool", ToolCallID: id, Content: fmt.Sprintf("result-round-%03d ", i) + strings.Repeat("x", payload)},
		)
	}
	return append(transcript, llm.ChatMessage{Role: "assistant", Content: "final answer newest"})
}

func countWorkingMemory(messages []llm.ChatMessage) int {
	count := 0
	for _, message := range messages {
		if message.Role == "system" && strings.Contains(message.Content, "[x-bai working memory]") {
			count++
		}
	}
	return count
}

// assertToolPairsIntact fails when a tool result no longer follows the
// assistant message that requested it, which providers reject.
func assertToolPairsIntact(t *testing.T, messages []llm.ChatMessage) {
	t.Helper()
	pending := map[string]bool{}
	for i, message := range messages {
		switch message.Role {
		case "assistant":
			pending = map[string]bool{}
			for _, call := range message.ToolCalls {
				pending[call.ID] = true
			}
		case "tool":
			if !pending[message.ToolCallID] {
				t.Fatalf("message %d: tool result %q has no preceding assistant call", i, message.ToolCallID)
			}
		default:
			pending = map[string]bool{}
		}
	}
}

func TestDurableTranscriptBudgetClamps(t *testing.T) {
	if got := durableTranscriptBudget(0); got != durableTranscriptFloorChars {
		t.Fatalf("zero budget should use the floor, got %d", got)
	}
	if got := durableTranscriptBudget(1000); got != durableTranscriptFloorChars {
		t.Fatalf("small budget should use the floor, got %d", got)
	}
	if got := durableTranscriptBudget(200000); got != 600000 {
		t.Fatalf("mid budget should scale by the multiplier, got %d", got)
	}
	if got := durableTranscriptBudget(100 << 20); got != durableTranscriptCeilingChars {
		t.Fatalf("huge budget should hit the ceiling, got %d", got)
	}
}

// saveSession used to keep only the newest 120 messages, which dropped the
// original goal and every early decision from the resumable history. It now
// folds older rounds into the working memory instead.
func TestSaveSessionFoldsOverBudgetTranscriptInsteadOfChopping(t *testing.T) {
	dir := t.TempDir()
	req := Request{SessionDir: dir, SessionID: "fold-session", Goal: "audit the ledger goal", LLM: config.LLMConfig{MaxContextChars: 1000}}
	transcript := longToolTranscript(200, 2200)
	before := agentloop.MessageChars(transcript)
	budget := durableTranscriptBudget(req.LLM.MaxContextChars)
	if before <= budget {
		t.Fatalf("test transcript must exceed the durable budget: %d <= %d", before, budget)
	}
	if err := saveSession(req, Result{Final: "done", Transcript: transcript}); err != nil {
		t.Fatal(err)
	}
	rec, err := LoadSession(dir, "fold-session")
	if err != nil {
		t.Fatal(err)
	}
	after := agentloop.MessageChars(rec.Messages)
	if after > budget {
		t.Fatalf("saved transcript still over the durable budget: %d > %d", after, budget)
	}
	if len(rec.Messages) < 4 || rec.Messages[0].Role != "system" || rec.Messages[0].Content != "frame" {
		t.Fatalf("system frame lost: %+v", rec.Messages[:min(len(rec.Messages), 2)])
	}
	if rec.Messages[1].Role != "user" || rec.Messages[1].Content != "audit the ledger goal" {
		t.Fatalf("original goal lost from the durable transcript: %+v", rec.Messages[1])
	}
	if countWorkingMemory(rec.Messages) != 1 {
		t.Fatalf("expected one working memory, got %d", countWorkingMemory(rec.Messages))
	}
	joined := strings.Builder{}
	for _, message := range rec.Messages {
		joined.WriteString(message.Content)
		joined.WriteString("\n")
	}
	if !strings.Contains(joined.String(), "result-round-199 ") || !strings.Contains(joined.String(), "final answer newest") {
		t.Fatal("newest rounds were not kept verbatim")
	}
	if strings.Contains(joined.String(), "result-round-000 x") {
		t.Fatal("oldest round should have been folded, not kept verbatim")
	}
	assertToolPairsIntact(t, rec.Messages)

	// Within budget nothing is reshaped, however many messages there are.
	small := longToolTranscript(200, 10)
	if err := saveSession(Request{SessionDir: dir, SessionID: "small-session", LLM: req.LLM}, Result{Transcript: small}); err != nil {
		t.Fatal(err)
	}
	rec, err = LoadSession(dir, "small-session")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Messages) != len(small) || countWorkingMemory(rec.Messages) != 0 {
		t.Fatalf("within-budget transcript was reshaped: %d messages (want %d), memories=%d", len(rec.Messages), len(small), countWorkingMemory(rec.Messages))
	}
}

func TestCompactSessionFoldsAndPersists(t *testing.T) {
	dir := t.TempDir()
	transcript := longToolTranscript(40, 400)
	if err := saveSession(Request{SessionDir: dir, SessionID: "explicit"}, Result{Transcript: transcript}); err != nil {
		t.Fatal(err)
	}
	before := agentloop.MessageChars(transcript)
	summaries := 0
	summarizer := agentloop.Summarizer(func(_ context.Context, previous string, dropped []llm.ChatMessage) (string, error) {
		summaries++
		return fmt.Sprintf("stub memory: %d rounds folded", len(dropped)), nil
	})

	result, err := CompactSession(context.Background(), dir, "explicit", 4000, summarizer)
	if err != nil {
		t.Fatal(err)
	}
	if !result.Changed || result.BeforeChars != before || result.AfterChars >= before || result.AfterChars > 4000 || result.AfterMessages >= result.BeforeMessages {
		t.Fatalf("unexpected result: %+v (before=%d)", result, before)
	}
	if summaries != 1 {
		t.Fatalf("summarizer should run once, ran %d times", summaries)
	}
	rec, err := LoadSession(dir, "explicit")
	if err != nil {
		t.Fatal(err)
	}
	if agentloop.MessageChars(rec.Messages) != result.AfterChars || len(rec.Messages) != result.AfterMessages {
		t.Fatalf("persisted transcript disagrees with the result: chars=%d msgs=%d result=%+v", agentloop.MessageChars(rec.Messages), len(rec.Messages), result)
	}
	if rec.Messages[1].Content != "audit the ledger goal" {
		t.Fatalf("original goal lost: %+v", rec.Messages[1])
	}
	if countWorkingMemory(rec.Messages) != 1 {
		t.Fatalf("expected one working memory, got %d", countWorkingMemory(rec.Messages))
	}
	memory := ""
	for _, message := range rec.Messages {
		if message.Role == "system" && strings.Contains(message.Content, "[x-bai working memory]") {
			memory = message.Content
		}
	}
	if !strings.Contains(memory, "stub memory:") {
		t.Fatalf("working memory did not come from the summarizer: %q", memory)
	}
	if last := rec.Messages[len(rec.Messages)-1]; last.Content != "final answer newest" {
		t.Fatalf("newest message lost: %q", last.Content)
	}
	assertToolPairsIntact(t, rec.Messages)

	// Already within target: reported unchanged, nothing rewritten.
	again, err := CompactSession(context.Background(), dir, "explicit", 4000, summarizer)
	if err != nil {
		t.Fatal(err)
	}
	if again.Changed || again.BeforeChars != result.AfterChars || again.AfterChars != result.AfterChars || summaries != 1 {
		t.Fatalf("second compaction should be a no-op: %+v summaries=%d", again, summaries)
	}

	// Unknown session surfaces the load error.
	if _, err := CompactSession(context.Background(), dir, "missing", 4000, nil); err == nil {
		t.Fatal("missing session must return an error")
	}

	// A cancelled context must not persist a half-built fold.
	if err := saveSession(Request{SessionDir: dir, SessionID: "cancelled"}, Result{Transcript: transcript}); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	cancelled, err := CompactSession(ctx, dir, "cancelled", 4000, func(ctx context.Context, _ string, _ []llm.ChatMessage) (string, error) {
		return "", ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || cancelled.Changed {
		t.Fatalf("cancelled compaction: err=%v result=%+v", err, cancelled)
	}
	rec, err = LoadSession(dir, "cancelled")
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Messages) != len(transcript) {
		t.Fatalf("cancelled compaction rewrote the session: %d messages, want %d", len(rec.Messages), len(transcript))
	}
}
