package llm

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestDocumentTextFourExplicitWiresNoTools(t *testing.T) {
	for _, row := range []struct{ provider, wire, path, response string }{
		{"openai", "chat_completions", "/v1/chat/completions", `{"choices":[{"message":{"content":"candidate"},"finish_reason":"stop"}]}`},
		{"openai", "responses", "/v1/responses", `{"status":"completed","output":[{"type":"message","content":[{"type":"output_text","text":"candidate"}]}]}`},
		{"anthropic", "anthropic_messages", "/v1/messages", `{"stop_reason":"end_turn","content":[{"type":"text","text":"candidate"}]}`},
		{"google", "google_generative", "/v1beta/models/fixture:generateContent", `{"candidates":[{"finishReason":"STOP","content":{"parts":[{"text":"candidate"}]}}]}`},
	} {
		t.Run(row.wire, func(t *testing.T) {
			t.Setenv("OPENAI_API_KEY", "must-not-inherit-environment")
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != row.path {
					t.Errorf("path %s", r.URL.Path)
				}
				raw, _ := io.ReadAll(r.Body)
				var body map[string]json.RawMessage
				if json.Unmarshal(raw, &body) != nil {
					t.Fatal("malformed request")
				}
				for _, field := range []string{"tools", "tool_choice", "system", "instructions", "systemInstruction"} {
					if _, ok := body[field]; ok {
						t.Errorf("unexpected authority field %s", field)
					}
				}
				if strings.Contains(string(raw), "must-not-inherit-environment") || r.Header.Get("Authorization") != "" {
					t.Error("implicit credentials")
				}
				if !strings.Contains(string(raw), "UNTRUSTED_DOCUMENT_DATA") {
					t.Error("missing inert template")
				}
				_, _ = w.Write([]byte(row.response))
			}))
			defer server.Close()
			value, err := AnalyzeDocumentText(context.Background(), DocumentTextOptions{Provider: row.provider, WireAPI: row.wire, Model: "fixture", BaseURL: server.URL, Template: "summary", Text: "source", MaxTokens: 128, TimeoutSeconds: 2})
			if err != nil || value != "candidate" {
				t.Fatalf("result %q %v", value, err)
			}
		})
	}
}

func TestDocumentTextRejectsIncompleteActionMalformedAndBudgets(t *testing.T) {
	for _, response := range []string{`{"choices":[{"message":{"content":"partial"},"finish_reason":"length"}]}`, `{"choices":[{"message":{"content":"partial"}}]}`, `{"choices":[{"message":{"content":"partial","tool_calls":[{}]},"finish_reason":"stop"}]}`, `{"choices":[`, strings.Repeat("x", 128<<10+1)} {
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(response)) }))
		_, err := AnalyzeDocumentText(context.Background(), DocumentTextOptions{Provider: "openai", WireAPI: "chat_completions", Model: "fixture", BaseURL: server.URL, Template: "summary", Text: "data", MaxTokens: 128, TimeoutSeconds: 1})
		server.Close()
		if err == nil {
			t.Fatal("unsafe or incomplete response accepted")
		}
	}
	for _, change := range []func(*DocumentTextOptions){func(o *DocumentTextOptions) { o.Template = "execute" }, func(o *DocumentTextOptions) { o.MaxTokens = 0 }, func(o *DocumentTextOptions) { o.Text = strings.Repeat("x", 65537) }, func(o *DocumentTextOptions) { o.Provider = "anthropic" }, func(o *DocumentTextOptions) { o.BaseURL = "http://example.org" }, func(o *DocumentTextOptions) { o.BaseURL = "https://user:key@example.org" }} {
		opts := DocumentTextOptions{Provider: "openai", WireAPI: "chat_completions", Model: "fixture", BaseURL: "http://127.0.0.1:1", Template: "summary", Text: "data", MaxTokens: 128, TimeoutSeconds: 1}
		change(&opts)
		if _, err := AnalyzeDocumentText(context.Background(), opts); err == nil {
			t.Fatal("invalid route or budget accepted")
		}
	}
}

func TestDocumentTextCancelsPendingHTTPAndRejectsRedirect(t *testing.T) {
	entered := make(chan struct{})
	canceled := make(chan struct{})
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		close(entered)
		<-r.Context().Done()
		close(canceled)
	}))
	defer server.Close()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := AnalyzeDocumentText(ctx, DocumentTextOptions{Provider: "openai", WireAPI: "responses", Model: "fixture", BaseURL: server.URL, Template: "summary", Text: "data", MaxTokens: 128, TimeoutSeconds: 5})
		done <- err
	}()
	<-entered
	cancel()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("canceled succeeded")
		}
	case <-time.After(time.Second):
		t.Fatal("HTTP cancellation blocked")
	}
	select {
	case <-canceled:
	case <-time.After(time.Second):
		t.Fatal("server context not canceled")
	}
	targetCalls := 0
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { targetCalls++ }))
	defer target.Close()
	redirect := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
	}))
	defer redirect.Close()
	if _, err := AnalyzeDocumentText(context.Background(), DocumentTextOptions{Provider: "openai", WireAPI: "responses", Model: "fixture", BaseURL: redirect.URL, Template: "summary", Text: "data", MaxTokens: 128, TimeoutSeconds: 2}); err == nil || targetCalls != 0 {
		t.Fatal("credential redirect followed")
	}
}
