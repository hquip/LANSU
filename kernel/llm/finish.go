package llm

import "strings"

// IsPolicyStop recognizes structured provider outcomes only. A response's
// prose is never used to classify a provider-side policy decision.
func IsPolicyStop(reason string) bool {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "refusal", "content_filter", "safety", "recitation", "blocklist", "prohibited_content", "spii":
		return true
	default:
		return false
	}
}

// setFinishReason preserves native provider metadata. Only recognized normal
// terminal reasons make a finished turn safe to execute; other explicit reasons
// include token limits, safety stops, pauses, and provider-side failures.
func setFinishReason(turn *Turn, reason string, completeReasons ...string) {
	if reason == "" {
		return
	}
	turn.FinishReason = reason
	for _, complete := range completeReasons {
		if reason == complete {
			return
		}
	}
	markIncomplete(turn, reason)
}

func markIncomplete(turn *Turn, reason string) {
	turn.Incomplete = true
	turn.IncompleteReason = reason
}

func markStreamEOF(turn *Turn) {
	if !turn.Incomplete {
		markIncomplete(turn, "stream_eof")
	}
}
