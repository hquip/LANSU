package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xbai/config"
)

func TestGeminiProviderBuildsGenerateContentRequest(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/models/gemini-test:generateContent") {
			t.Fatalf("unexpected Gemini path: %s", r.URL.Path)
		}
		if r.Header.Get("x-goog-api-key") != "gemini-secret" {
			t.Fatalf("missing Gemini API key header")
		}
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload["systemInstruction"] == nil || payload["contents"] == nil || payload["tools"] == nil {
			t.Fatalf("incomplete Gemini payload: %#v", payload)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"candidates":[{"content":{"parts":[{"text":"checked"},{"functionCall":{"name":"read_file","args":{"path":"a.txt"}}}]}}],"usageMetadata":{"totalTokenCount":7}}`))
	}))
	defer server.Close()

	provider := NewGeminiProvider(config.LLMConfig{BaseURL: server.URL, APIKey: "gemini-secret", Model: "gemini-test", MaxTokens: 128})
	turn, err := provider.Complete(context.Background(), []ChatMessage{
		{Role: "system", Content: "system"},
		{Role: "user", Content: "inspect"},
	}, []ToolSpec{{Name: "read_file", Description: "read", Parameters: map[string]any{"type": "object"}}})
	if err != nil {
		t.Fatal(err)
	}
	if turn.Content != "checked" || len(turn.ToolCalls) != 1 || turn.ToolCalls[0].Name != "read_file" || turn.ToolCalls[0].Arguments != `{"path":"a.txt"}` {
		t.Fatalf("unexpected Gemini turn: %#v", turn)
	}
	if turn.Usage["totalTokenCount"] != float64(7) {
		t.Fatalf("usage not preserved: %#v", turn.Usage)
	}
}

func TestGeminiProviderStreamsTextAndFunctionCall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.Contains(r.URL.RawQuery, "alt=sse") {
			t.Fatalf("stream endpoint missing alt=sse: %s", r.URL.String())
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"hello \"}]}}]}\n\n")
		fmt.Fprint(w, "data: {\"candidates\":[{\"content\":{\"parts\":[{\"text\":\"world\"},{\"functionCall\":{\"name\":\"lookup\",\"args\":{\"q\":\"x\"}}}]}}]}\n\n")
	}))
	defer server.Close()

	provider := NewGeminiProvider(config.LLMConfig{Stream: true, BaseURL: server.URL, Model: "gemini-stream"})
	var deltas strings.Builder
	turn, err := provider.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "go"}}, nil, func(delta StreamDelta) { deltas.WriteString(delta.Content) })
	if err != nil {
		t.Fatal(err)
	}
	if turn.Content != "hello world" || deltas.String() != "hello world" || len(turn.ToolCalls) != 1 || turn.ToolCalls[0].Arguments != `{"q":"x"}` {
		t.Fatalf("unexpected Gemini stream turn=%#v deltas=%q", turn, deltas.String())
	}
}

func TestGeminiToolResultUsesOriginalFunctionName(t *testing.T) {
	_, contents := geminiContents([]ChatMessage{
		{Role: "user", Content: "inspect"},
		{Role: "assistant", ToolCalls: []ToolCall{{ID: "call-1", Name: "lookup", Arguments: `{"q":"x"}`}}},
		{Role: "tool", ToolCallID: "call-1", Content: `{"value":1}`},
	})
	encoded, err := json.Marshal(contents)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), `"name":"call-1"`) || !strings.Contains(string(encoded), `"name":"lookup"`) {
		t.Fatalf("Gemini function response used call id instead of function name: %s", encoded)
	}
}

func TestGeminiEndpointPreservesExistingQuery(t *testing.T) {
	got := geminiEndpoint("https://vertex.example/v1beta?api-version=1", "gemini-pro", true)
	if !strings.Contains(got, "api-version=1") || !strings.Contains(got, "alt=sse") || !strings.Contains(got, ":streamGenerateContent") {
		t.Fatalf("Gemini endpoint lost or malformed query: %s", got)
	}
}

func TestNewProviderSelectsNativeGemini(t *testing.T) {
	provider, ok := NewProvider(config.LLMConfig{Provider: "gemini", Model: "gemini-2.5-pro"}).(*GeminiProvider)
	if !ok || provider.Config.Provider != "google" || provider.Config.BaseURL == "" {
		t.Fatalf("Gemini provider selection failed: %#v", provider)
	}
}
