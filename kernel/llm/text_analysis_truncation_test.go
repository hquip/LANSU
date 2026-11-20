package llm

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestDocumentTextTruncationIsTypedAndReturnsNoPartialCandidate(t *testing.T) {
	for _, row := range []struct{ provider, wire, response string }{
		{"openai", "chat_completions", `{"choices":[{"finish_reason":"length","message":{"content":"partial"}}]}`},
		{"openai", "responses", `{"status":"incomplete","incomplete_details":{"reason":"max_output_tokens"},"output":[{"type":"message","content":[{"type":"output_text","text":"partial"}]}]}`},
		{"anthropic", "anthropic_messages", `{"stop_reason":"max_tokens","content":[{"type":"text","text":"partial"}]}`},
		{"google", "google_generative", `{"candidates":[{"finishReason":"MAX_TOKENS","content":{"parts":[{"text":"partial"}]}}]}`},
	} {
		t.Run(row.wire, func(t *testing.T) {
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(row.response)) }))
			defer server.Close()
			text, err := AnalyzeDocumentText(context.Background(), DocumentTextOptions{Provider: row.provider, WireAPI: row.wire, Model: "fixture", BaseURL: server.URL, Template: "summary", Text: "explicit source", MaxTokens: 128, TimeoutSeconds: 2})
			if text != "" || !errors.Is(err, ErrDocumentOutputTruncated) {
				t.Fatalf("partial candidate or untyped error: %q %v", text, err)
			}
		})
	}
}
