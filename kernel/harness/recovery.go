package harness

import (
	"strings"
	"xbai/llm"
)

func isLengthStop(turn *llm.Turn) bool {
	switch strings.ToLower(turn.FinishReason) {
	case "length", "max_tokens", "max_output_tokens":
		return true
	}
	if strings.EqualFold(turn.FinishReason, "incomplete") || turn.FinishReason == "" {
		switch strings.ToLower(turn.IncompleteReason) {
		case "length", "max_tokens", "max_output_tokens":
			return true
		}
	}
	return false
}
