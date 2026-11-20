package harness

import (
	"fmt"
	"strings"

	"xbai/llm"
)

const (
	// stateReminderMarker prefixes the synthetic user message that restates the
	// current goal and task state. At most one such message exists at a time.
	stateReminderMarker       = "[x-bai task state]"
	defaultStateReminderEvery = 10
	stateReminderGoalChars    = 600
	stateReminderStateChars   = 1800
)

// isStateReminder reports whether message is a synthetic task-state reminder.
func isStateReminder(message llm.ChatMessage) bool {
	return message.Role == "user" && strings.HasPrefix(message.Content, stateReminderMarker)
}

// stateReminderEvery returns the reminder cadence in steps, or 0 when disabled.
func (r *Runner) stateReminderEvery() int {
	switch {
	case r.StateReminderEvery < 0:
		return 0
	case r.StateReminderEvery == 0:
		return defaultStateReminderEvery
	default:
		return r.StateReminderEvery
	}
}

// stateReminder returns the reminder due at this step, or "". A reminder is due
// every StateReminderEvery steps and right after compaction rewrote the
// transcript, because that is when a model is most likely to lose the thread.
func (r *Runner) stateReminder(goal string, step, maxSteps int, compacted bool) string {
	every := r.stateReminderEvery()
	if every == 0 {
		return ""
	}
	if !compacted && (step < 2 || step%every != 0) {
		return ""
	}
	state := ""
	if r.StateProvider != nil {
		state = strings.TrimSpace(r.StateProvider())
	}
	return buildStateReminder(goal, step, maxSteps, state, compacted)
}

func buildStateReminder(goal string, step, maxSteps int, state string, compacted bool) string {
	var b strings.Builder
	b.WriteString(stateReminderMarker)
	fmt.Fprintf(&b, "\nstep %d of %d", step, maxSteps)
	if compacted {
		b.WriteString("; older rounds were just folded into the working memory above")
	}
	b.WriteString("\ncurrent goal: ")
	b.WriteString(clamp(strings.Join(strings.Fields(goal), " "), stateReminderGoalChars))
	if state != "" {
		b.WriteString("\n")
		b.WriteString(clamp(state, stateReminderStateChars))
	}
	b.WriteString("\nContinue from the current state: do not restart completed work, do not repeat tool calls whose results you already have, and give the final answer as soon as the goal is met.")
	return b.String()
}

// injectStateReminder removes any previous reminder and appends the new one as
// the last message, so the model reads it right before it answers.
func injectStateReminder(messages []llm.ChatMessage, reminder string) []llm.ChatMessage {
	out := make([]llm.ChatMessage, 0, len(messages)+1)
	for _, message := range messages {
		if isStateReminder(message) {
			continue
		}
		out = append(out, message)
	}
	if strings.TrimSpace(reminder) == "" {
		return out
	}
	return append(out, llm.ChatMessage{Role: "user", Content: reminder})
}
