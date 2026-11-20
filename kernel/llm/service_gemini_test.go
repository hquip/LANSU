package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGeminiServiceRoundTripPreservesSignedTools(t *testing.T) {
	for _, stream := range []bool{false, true} {
		t.Run(fmt.Sprint(stream), func(t *testing.T) {
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				if r.Header.Get("x-goog-api-key") != "test-key" {
					t.Error("missing Gemini key")
				}
				var request map[string]any
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Fatal(err)
				}
				response := `{"candidates":[{"content":{"role":"model","parts":[{"functionCall":{"id":"signed-call","name":"echo","args":{"value":"hello"}},"thoughtSignature":"signed-proof"}]},"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":4,"cachedContentTokenCount":1,"candidatesTokenCount":2}}`
				if calls == 2 {
					body, _ := json.Marshal(request)
					if !strings.Contains(string(body), `"thoughtSignature":"signed-proof"`) || !strings.Contains(string(body), `"functionResponse"`) {
						t.Errorf("signed replay or tool result missing: %s", body)
					}
					response = `{"candidates":[{"content":{"role":"model","parts":[{"text":"done"}]},"finishReason":"STOP"}]}`
				}
				if strings.Contains(r.URL.Path, ":streamGenerateContent") {
					w.Header().Set("Content-Type", "text/event-stream")
					fmt.Fprintf(w, "data: %s\n\n", response)
				} else {
					w.Header().Set("Content-Type", "application/json")
					fmt.Fprint(w, response)
				}
			}))
			defer server.Close()
			provider, err := NewService(ServiceConfig{Format: FormatGemini, BaseURL: server.URL, APIKey: "test-key", Model: "gemini-test", MaxRetries: -1})
			if err != nil {
				t.Fatal(err)
			}
			complete := func(req CompletionRequest) (ChatMessage, string, TokenUsage, error) {
				if !stream {
					return provider.Complete(context.Background(), req)
				}
				acc := NewAccumulator()
				for ev, err := range provider.Stream(context.Background(), req) {
					if err != nil {
						return ChatMessage{}, "", TokenUsage{}, err
					}
					acc.Add(ev)
				}
				return acc.Message(), acc.StopReason, acc.Usage, nil
			}
			req := CompletionRequest{System: []string{"system"}, Messages: []ChatMessage{UserText("hello")}, Tools: []ToolSpec{{Name: "echo", Parameters: map[string]any{"type": "object"}}}}
			first, stop, usage, err := complete(req)
			if err != nil {
				t.Fatal(err)
			}
			if stop != "tool_use" || first.Protocol == nil || usage.CacheRead != 1 || len(first.ToolUses()) != 1 {
				t.Fatalf("first=%+v stop=%s usage=%+v", first, stop, usage)
			}
			// A real transcript round-trip must preserve the opaque provider state.
			raw, _ := json.Marshal(first)
			first = ChatMessage{}
			if err = json.Unmarshal(raw, &first); err != nil {
				t.Fatal(err)
			}
			req.Messages = append(req.Messages, first, FromParts(RoleUser, []Part{ToolResultText(first.ToolUses()[0].ID, "hello", false)}))
			final, stop, _, err := complete(req)
			if err != nil || final.Text() != "done" || stop != "end_turn" {
				t.Fatalf("final=%+v stop=%s err=%v", final, stop, err)
			}
		})
	}
}
func TestGeminiStreamNeverRetriesAfterSuccessfulHeaders(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {broken}\n\n")
	}))
	defer server.Close()
	provider, _ := NewService(ServiceConfig{Format: FormatGemini, BaseURL: server.URL, Model: "gemini-test", MaxRetries: 2})
	failed := false
	for _, err := range provider.Stream(context.Background(), CompletionRequest{Messages: []ChatMessage{UserText("hello")}}) {
		if err != nil {
			failed = true
		}
	}
	if !failed || calls != 1 {
		t.Fatalf("failed=%v attempts=%d", failed, calls)
	}
}
