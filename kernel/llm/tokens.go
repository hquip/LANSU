package llm

import "unicode"

// EstimateTokens approximates the token count of text without a
// provider-specific tokenizer. ASCII runs are counted at ~4 characters per
// token; CJK runes are counted as one token each because they usually map to a
// single token. The result is used for compaction budgeting and cost
// estimation, never for billing.
func EstimateTokens(text string) int {
	if text == "" {
		return 0
	}
	ascii := 0
	wide := 0
	for _, r := range text {
		switch {
		case r < 128:
			ascii++
		case isWideRune(r):
			wide++
		default:
			ascii++
		}
	}
	tokens := (ascii+3)/4 + wide
	if tokens == 0 {
		tokens = 1
	}
	return tokens
}

func isWideRune(r rune) bool {
	return unicode.Is(unicode.Han, r) ||
		unicode.Is(unicode.Hiragana, r) ||
		unicode.Is(unicode.Katakana, r) ||
		unicode.Is(unicode.Hangul, r)
}

// EstimateMessagesTokens sums estimated tokens across a transcript, adding a
// small per-message and per-tool-call framing overhead that providers also
// count toward the context window.
func EstimateMessagesTokens(messages []ChatMessage) int {
	total := 0
	for _, m := range messages {
		total += EstimateTokens(m.Content) + 4
		if m.Protocol != nil {
			for _, raw := range m.Protocol.Items {
				total += EstimateTokens(string(raw))
			}
		}
		for _, picture := range m.Images {
			total += (NativeImageContextChars(picture) + 3) / 4
		}
		for _, c := range m.ToolCalls {
			total += EstimateTokens(c.Name) + EstimateTokens(c.Arguments) + 4
		}
	}
	return total
}
