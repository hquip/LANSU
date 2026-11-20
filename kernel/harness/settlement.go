package harness

import (
	"context"
	"strings"

	"xbai/llm"
)

// Settlement is the local, tool-free wrap-up policy used after step exhaustion.
type Settlement struct {
	Prompt   string
	MaxTurns int
}

// settle implements bounded finalization without replacing the native
// model protocol, image support, whole-batch preflight or durable checkpoints.
// No tools are advertised or executed. It never upgrades exhaustion to success.
func (r *Runner) settle(ctx context.Context, messages, full []llm.ChatMessage, maxSteps int) string {
	turns := r.SettlementTurns
	if turns > 2 {
		turns = 2
	}
	policy := Settlement{
		MaxTurns: turns,
		Prompt:   "The execution step budget is exhausted. Do not call any tools. Summarize verified work, evidence references, unresolved items and the next step. Explicitly state that the task is incomplete; do not claim a coverage gate passed.",
	}
	reminder := llm.ChatMessage{Role: "user", Content: policy.Prompt}
	messages = append(cloneChatMessages(messages), reminder)
	full = append(cloneChatMessages(full), reminder)
	for attempt := 1; attempt <= policy.MaxTurns; attempt++ {
		turn, _, err := r.chatWithRetry(ctx, maxSteps+attempt, messages, nil)
		if err != nil {
			return ""
		}
		if len(turn.ToolCalls) != 0 || modelOutputError(turn) != nil {
			continue
		}
		text := strings.TrimSpace(turn.Content)
		if text == "" {
			continue
		}
		message := llm.AssistantMessage(turn)
		r.checkpoint(append(messages, message))
		r.fullCheckpoint(append(full, message))
		r.emit(Step{Kind: StepThought, Text: text, StepNo: maxSteps + attempt})
		return text
	}
	return ""
}
