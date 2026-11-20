package compaction

import (
	"context"
	"fmt"
	"strings"

	"xbai/llm"
)

// Summarizer maintains the working memory of a running task. It receives the
// previous memory ("" on the first compaction) and the rounds compaction is
// about to drop, and returns the updated memory that replaces the previous
// one. Returning "" (or an error) selects the deterministic fallback.
type Summarizer func(ctx context.Context, previous string, dropped []llm.ChatMessage) (string, error)

const (
	// summarizerInputChars bounds the history handed to the model; the newest
	// lines win when the dropped history is larger than this.
	summarizerInputChars   = 48000
	summarizerMessageChars = 2400
)

const summarizationSystemPrompt = `You maintain the working memory of an autonomous coding agent that is in the middle of a long task. Older rounds of its conversation are about to be removed from the context window; your output is the ONLY record of them the agent will keep.

You receive PREVIOUS MEMORY (may be empty) and NEW HISTORY (the rounds being removed, oldest first). Write the UPDATED MEMORY that replaces the previous memory.

Rules:
- Keep every still-relevant fact from PREVIOUS MEMORY. Never drop the task goal, user constraints, decisions, or unfinished work.
- Fold in the new facts from NEW HISTORY. When a fact changed, keep the newest state and drop the stale version. Remove exact duplicates only.
- Record the concrete anchors the agent needs to continue without redoing work: file paths, symbols, commands and their outcomes, errors and how they were resolved, what was verified and how.
- Record dead ends and mistakes explicitly so they are not repeated.
- Never invent or guess. If something is uncertain, say so.
- Use terse bullets under exactly these headings: Goal & constraints / Done / Findings / Files & commands / Open items & next step / Pitfalls to avoid.
- Stay under about %d characters. Output only the memory, no preamble.`

// NewLLMSummarizer returns a Summarizer that asks provider to merge dropped
// history into the working memory. It returns "" (not an error) when the
// provider is nil, when there is nothing to summarize, or when the reply is
// empty, so callers fall back to the deterministic extractor.
func NewLLMSummarizer(provider llm.Provider) Summarizer {
	return func(ctx context.Context, previous string, dropped []llm.ChatMessage) (string, error) {
		if provider == nil || len(dropped) == 0 {
			return "", nil
		}
		request := []llm.ChatMessage{
			{Role: "system", Content: fmt.Sprintf(summarizationSystemPrompt, compactMemoryChars)},
			{Role: "user", Content: renderSummarizerInput(previous, dropped)},
		}
		turn, err := provider.Complete(ctx, request, nil)
		if err != nil {
			return "", err
		}
		if turn == nil {
			return "", nil
		}
		if err := modelOutputError(turn); err != nil {
			return "", err
		}
		return strings.TrimSpace(turn.Content), nil
	}
}

// renderSummarizerInput lays out the previous memory and the dropped history
// for the model. Every message is clipped and, when the history is larger than
// the input budget, the oldest lines are omitted first.
func renderSummarizerInput(previous string, dropped []llm.ChatMessage) string {
	var lines []string
	for _, message := range dropped {
		if isStateReminder(message) || isMemoryMessage(message) {
			continue
		}
		if text := strings.TrimSpace(message.Content); text != "" {
			lines = append(lines, message.Role+": "+clamp(text, summarizerMessageChars))
		}
		for _, call := range message.ToolCalls {
			lines = append(lines, "assistant->tool "+call.Name+" "+clamp(call.Arguments, summarizerMessageChars))
		}
	}
	total := 0
	start := len(lines)
	for start > 0 && total+len(lines[start-1])+1 <= summarizerInputChars {
		total += len(lines[start-1]) + 1
		start--
	}

	var b strings.Builder
	b.WriteString("PREVIOUS MEMORY:\n")
	if strings.TrimSpace(previous) == "" {
		b.WriteString("(empty)\n")
	} else {
		b.WriteString(strings.TrimSpace(previous))
		b.WriteString("\n")
	}
	b.WriteString("\nNEW HISTORY (oldest first):\n")
	if start > 0 {
		fmt.Fprintf(&b, "(%d earlier lines omitted for size)\n", start)
	}
	for _, line := range lines[start:] {
		b.WriteString(line)
		b.WriteString("\n")
	}
	b.WriteString("\nWrite the UPDATED MEMORY now.")
	return b.String()
}
