package llm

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
