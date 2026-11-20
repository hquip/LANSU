package llm

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"xbai/config"
)

func TestOpenAIChatStreamingTextAndToolCall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var payload map[string]any
		if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
			t.Fatal(err)
		}
		if payload["stream"] != true {
			t.Fatalf("stream payload = %#v", payload["stream"])
		}
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"model\":\"gpt-stream\",\"choices\":[{\"delta\":{\"content\":\"Hello \"}}]}\n\n")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"content\":\"world\",\"tool_calls\":[{\"index\":0,\"id\":\"call-1\",\"function\":{\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\"}}]}}]}\n\n")
		fmt.Fprint(w, "data: {\"choices\":[{\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"a.txt\\\"}\"}}]}}]}\n\n")
		fmt.Fprint(w, "data: {\"usage\":{\"total_tokens\":7},\"choices\":[]}\n\n")
		fmt.Fprint(w, "data: [DONE]\n\n")
	}))
	defer server.Close()
	p := NewOpenAICompatibleProvider(config.LLMConfig{Stream: true, BaseURL: server.URL, Model: "gpt-stream"})
	var deltas strings.Builder
	turn, err := p.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "go"}}, []ToolSpec{{Name: "read_file"}}, func(delta StreamDelta) {
		deltas.WriteString(delta.Content)
	})
	if err != nil {
		t.Fatal(err)
	}
	if turn.Content != "Hello world" || deltas.String() != turn.Content || turn.Model != "gpt-stream" {
		t.Fatalf("turn=%#v deltas=%q", turn, deltas.String())
	}
	if len(turn.ToolCalls) != 1 || turn.ToolCalls[0].Name != "read_file" || turn.ToolCalls[0].Arguments != `{"path":"a.txt"}` {
		t.Fatalf("stream tool call=%#v", turn.ToolCalls)
	}
}

func TestOpenAIResponsesStreamingTextAndToolCall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"streamed\"}\n\n")
		fmt.Fprint(w, "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":1,\"item\":{\"id\":\"item-1\",\"type\":\"function_call\",\"call_id\":\"call-2\",\"name\":\"read_file\",\"arguments\":\"\"}}\n\n")
		fmt.Fprint(w, "event: response.function_call_arguments.delta\ndata: {\"type\":\"response.function_call_arguments.delta\",\"item_id\":\"item-1\",\"output_index\":1,\"delta\":\"{\\\"path\\\":\\\"b.txt\\\"}\"}\n\n")
		fmt.Fprint(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-response\",\"usage\":{\"total_tokens\":5},\"output\":[{\"id\":\"item-1\",\"type\":\"function_call\",\"call_id\":\"call-2\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"b.txt\\\"}\"}]}}\n\n")
	}))
	defer server.Close()
	p := NewOpenAICompatibleProvider(config.LLMConfig{Stream: true, BaseURL: server.URL, Model: "gpt-response", WireAPI: "responses"})
	var text strings.Builder
	turn, err := p.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "go"}}, nil, func(delta StreamDelta) { text.WriteString(delta.Content) })
	if err != nil {
		t.Fatal(err)
	}
	if turn.Content != "streamed" || text.String() != "streamed" || turn.Model != "gpt-response" {
		t.Fatalf("turn=%#v delta=%q", turn, text.String())
	}
	if len(turn.ToolCalls) != 1 || turn.ToolCalls[0].Arguments != `{"path":"b.txt"}` {
		t.Fatalf("tool calls=%#v", turn.ToolCalls)
	}
}

func TestOpenAIResponsesStreamingMatchesTerminalCallByCallID(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		// A compatible gateway may expose the output item ID while streaming
		// and repeat the function call ID as the terminal snapshot item's id.
		fmt.Fprint(w, "event: response.output_item.added\ndata: {\"type\":\"response.output_item.added\",\"output_index\":0,\"item\":{\"id\":\"item-1\",\"type\":\"function_call\",\"call_id\":\"call-2\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"b.txt\\\"}\"}}\n\n")
		fmt.Fprint(w, "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"model\":\"gpt-response\",\"output\":[{\"id\":\"call-2\",\"type\":\"function_call\",\"call_id\":\"call-2\",\"name\":\"read_file\",\"arguments\":\"{\\\"path\\\":\\\"b.txt\\\"}\"}]}}\n\n")
	}))
	defer server.Close()

	provider := NewOpenAICompatibleProvider(config.LLMConfig{Stream: true, BaseURL: server.URL, Model: "gpt-response", WireAPI: "responses"})
	turn, err := provider.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "go"}}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if turn.Incomplete || len(turn.ToolCalls) != 1 || turn.ToolCalls[0].ID != "call-2" || turn.ToolCalls[0].Name != "read_file" {
		t.Fatalf("terminal call was not correlated by call_id: %+v", turn)
	}
}

func TestOpenAIStreamingFallsBackToJSONResponse(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"fallback","choices":[{"message":{"content":"whole response"}}]}`))
	}))
	defer server.Close()
	p := NewOpenAICompatibleProvider(config.LLMConfig{Stream: true, BaseURL: server.URL, Model: "fallback"})
	var delta string
	turn, err := p.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "go"}}, nil, func(d StreamDelta) { delta += d.Content })
	if err != nil || turn.Content != "whole response" || delta != "whole response" {
		t.Fatalf("turn=%#v delta=%q err=%v", turn, delta, err)
	}
}

func TestOpenAIChatStreamingRejectsOversizedToolIndex(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		fmt.Fprint(w, "data: {\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":999999,\"id\":\"bad\",\"function\":{\"name\":\"x\",\"arguments\":\"{}\"}}]}}]}\n\n")
	}))
	defer server.Close()
	p := NewOpenAICompatibleProvider(config.LLMConfig{Stream: true, BaseURL: server.URL, Model: "stream"})
	_, err := p.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "go"}}, nil, nil)
	if err == nil || !strings.Contains(err.Error(), "out of range") {
		t.Fatalf("error=%v, want bounded tool index rejection", err)
	}
}

func TestOpenAICompatibleProviderChatToolCall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Error(err)
		}
		if body["model"] != "test-model" {
			t.Errorf("model = %#v", body["model"])
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"model": "test-model", "choices": []any{map[string]any{
			"message": map[string]any{"role": "assistant", "content": "", "tool_calls": []any{map[string]any{
				"id": "call-1", "type": "function", "function": map[string]any{"name": "read_file", "arguments": `{"path":"a"}`},
			}}},
		}}})
	}))
	defer server.Close()

	provider := NewOpenAICompatibleProvider(config.LLMConfig{BaseURL: server.URL, Model: "test-model"})
	turn, err := provider.Complete(context.Background(), []ChatMessage{{Role: "user", Content: "inspect"}}, []ToolSpec{{Name: "read_file"}})
	if err != nil {
		t.Fatal(err)
	}
	if len(turn.ToolCalls) != 1 || turn.ToolCalls[0].Name != "read_file" {
		t.Fatalf("turn = %#v", turn)
	}
}

func TestOpenAICompatibleProviderResponsesFunctionCall(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/responses") {
			t.Errorf("path = %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"model":"gpt-test","output":[{"type":"message","content":[{"type":"output_text","text":"working"}]},{"type":"function_call","call_id":"call-2","name":"read_file","arguments":"{\"path\":\"a\"}"}]}`))
	}))
	defer server.Close()

	provider := NewOpenAICompatibleProvider(config.LLMConfig{BaseURL: server.URL, Model: "gpt-test", WireAPI: "responses"})
	turn, err := provider.Complete(context.Background(), []ChatMessage{{Role: "system", Content: "system"}, {Role: "user", Content: "inspect"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if turn.Content != "working" || len(turn.ToolCalls) != 1 || turn.ToolCalls[0].ID != "call-2" {
		t.Fatalf("turn = %#v", turn)
	}
}

func TestNewProviderUsesOllamaDefault(t *testing.T) {
	provider, ok := NewProvider(config.LLMConfig{Provider: "ollama", Model: "llama3"}).(*OpenAICompatibleProvider)
	if !ok || provider.Config.BaseURL != "http://127.0.0.1:11434/v1" {
		t.Fatalf("provider = %#v", provider)
	}
}

func TestNewProviderRoutesPiCatalogProvidersWithoutWrongFallback(t *testing.T) {
	for _, definition := range config.ProviderDefinitions() {
		if definition.ID == "ollama" {
			continue
		}
		provider := NewProvider(config.LLMConfig{Provider: definition.ID, Model: "fixture-model"})
		switch definition.ID {
		case "anthropic", "kimi-coding", "minimax", "minimax-cn", "vercel-ai-gateway":
			if _, ok := provider.(*AnthropicProvider); !ok {
				t.Fatalf("%s selected %T, want Anthropic-compatible provider", definition.ID, provider)
			}
		case "google":
			if _, ok := provider.(*GeminiProvider); !ok {
				t.Fatalf("google selected %T, want Gemini provider", provider)
			}
		case "amazon-bedrock", "azure-openai-responses", "google-vertex", "openai-codex", "radius":
			if _, ok := provider.(*UnavailableProvider); !ok {
				t.Fatalf("%s selected %T, want explicit unavailable provider", definition.ID, provider)
			}
		default:
			if definition.DefaultBaseURL == "" && (definition.Support == config.ProviderCredential || definition.Support == config.ProviderExtension) {
				if _, ok := provider.(*UnavailableProvider); !ok {
					t.Fatalf("%s selected %T without required endpoint", definition.ID, provider)
				}
				continue
			}
			compat, ok := provider.(*OpenAICompatibleProvider)
			if !ok {
				t.Fatalf("%s selected %T, want OpenAI-compatible provider", definition.ID, provider)
			}
			if definition.ID != "openai" && definition.DefaultBaseURL != "" && compat.Config.BaseURL == "https://api.openai.com/v1" {
				t.Fatalf("%s silently fell back to OpenAI endpoint", definition.ID)
			}
		}
	}
}

func TestProviderAuthHeadersRespectCatalog(t *testing.T) {
	for provider, header := range map[string]string{
		"azure-openai-responses": "api-key",
		"openai":                 "Authorization",
		"deepseek":               "Authorization",
	} {
		headers := make(http.Header)
		setProviderAuthHeader(headers, provider, "secret")
		if headers.Get(header) == "" {
			t.Fatalf("%s did not set %s: %#v", provider, header, headers)
		}
	}
}

func TestProviderEndpointBuilderPreservesAzureQueryAndDeploymentPath(t *testing.T) {
	base := "https://resource.openai.azure.com/openai/deployments/audit?api-version=2025-01-01"
	got := chatCompletionsURL(base)
	if got != "https://resource.openai.azure.com/openai/deployments/audit/chat/completions?api-version=2025-01-01" {
		t.Fatalf("Azure endpoint builder produced %q", got)
	}
	if responsesURL("https://api.example/v1/responses?api-version=1") != "https://api.example/v1/responses?api-version=1" {
		t.Fatal("responses endpoint duplicated an existing path with query")
	}
}

func TestDoRequestWithRetryOnBadGateway(t *testing.T) {
	calls := 0
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if calls == 1 {
			http.Error(w, `{"error":"upstream"}`, http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer server.Close()
	body, status, err := doRequestWithRetry(context.Background(), server.URL, "", []byte(`{"ping":true}`))
	if err != nil || status != http.StatusOK || calls != 2 || len(body) == 0 {
		t.Fatalf("body=%s status=%d calls=%d err=%v", body, status, calls, err)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) { return f(req) }

type oneShotReadCloser struct{ *strings.Reader }

func (oneShotReadCloser) Close() error { return nil }

func TestDoRequestWithRetryDoesNotReuseNonReplayableBody(t *testing.T) {
	calls := 0
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		calls++
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		if string(body) != `{"payload":true}` {
			t.Fatalf("request body = %q, want original payload", body)
		}
		return &http.Response{StatusCode: http.StatusBadGateway, Body: io.NopCloser(strings.NewReader(`{"error":"retry me"}`)), Header: make(http.Header)}, nil
	})}
	req, err := http.NewRequest(http.MethodPost, "http://fixture.invalid", oneShotReadCloser{strings.NewReader(`{"payload":true}`)})
	if err != nil {
		t.Fatal(err)
	}
	body, status, err := doRequestWithRetryClient(context.Background(), client, req, 3)
	if err != nil {
		t.Fatalf("request error = %v", err)
	}
	if calls != 1 || status != http.StatusBadGateway || len(body) == 0 {
		t.Fatalf("calls=%d status=%d body=%q; non-replayable request should stop after first response", calls, status, body)
	}
}
