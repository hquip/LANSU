package llm

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

var ErrIncompleteModelOutput = errors.New("agentloop: incomplete model output")

func CloneMessages(messages []ChatMessage) []ChatMessage {
	out := append([]ChatMessage(nil), messages...)
	for i := range out {
		out[i].ToolCalls = append([]ToolCall(nil), out[i].ToolCalls...)
		out[i].Protocol = cloneProtocol(out[i].Protocol)
		out[i].Results = append([]ToolResult(nil), out[i].Results...)
		if state := out[i].State; state != nil {
			copy := *state
			copy.Records = cloneParts(state.Records)
			if state.Boundary != nil {
				boundary := *state.Boundary
				boundary.ActiveSkills = append([]string(nil), boundary.ActiveSkills...)
				copy.Boundary = &boundary
			}
			out[i].State = &copy
		}
		out[i].Images = CloneVisionImages(out[i].Images)
	}
	return out
}

func MessageChars(messages []ChatMessage) int {
	maxInt := int(^uint(0) >> 1)
	total := 0
	add := func(value int) {
		if value <= 0 {
			return
		}
		if total > maxInt-value {
			total = maxInt
			return
		}
		total += value
	}
	for _, message := range messages {
		add(len(message.Content))
		if message.Protocol != nil {
			for _, raw := range message.Protocol.Items {
				add(len(raw))
			}
		}
		for _, picture := range message.Images {
			add(NativeImageContextChars(picture))
		}
		for _, call := range message.ToolCalls {
			add(len(call.Name))
			add(len(call.Arguments))
			add(len(call.ID))
		}
	}
	return total
}

func ClampText(value string, max int) string {
	if max <= 0 || len(value) <= max {
		return value
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(value[cut]) {
		cut--
	}
	return value[:cut] + "\n...[truncated]"
}

func ValidateTurn(turn *Turn) error {
	if turn == nil {
		return nil
	}
	incomplete := turn.Incomplete
	reason := strings.TrimSpace(turn.IncompleteReason)
	switch strings.ToLower(strings.TrimSpace(turn.FinishReason)) {
	case "length", "max_tokens", "max_output_tokens", "content_filter", "incomplete", "failed", "cancelled", "in_progress", "pause_turn", "refusal", "safety", "recitation", "other", "blocklist", "prohibited_content", "spii", "malformed_function_call", "unexpected_tool_call":
		incomplete = true
	case "tool_calls", "function_call", "tool_use":
		if len(turn.ToolCalls) == 0 {
			incomplete = true
			reason = "provider ended for tool calls without returning a tool batch"
		}
	}
	if !incomplete {
		return nil
	}
	if reason == "" {
		reason = strings.TrimSpace(turn.FinishReason)
	}
	if reason == "" {
		reason = "provider output did not complete"
	}
	return fmt.Errorf("%w: %s", ErrIncompleteModelOutput, reason)
}
