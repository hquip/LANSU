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

func TestAnthropicMessagesURL(t *testing.T) {
	for _, tc := range []struct {
		name string
		base string
		want string
	}{
		{"empty", "", "https://api.anthropic.com/v1/messages"},
		{"whitespace", " \t", "https://api.anthropic.com/v1/messages"},
		{"root", "https://gateway.example", "https://gateway.example/v1/messages"},
		{"root_slash", "https://gateway.example/", "https://gateway.example/v1/messages"},
		{"v1", "https://gateway.example/v1", "https://gateway.example/v1/messages"},
		{"v1_slash", "https://gateway.example/v1/", "https://gateway.example/v1/messages"},
		{"full", "https://gateway.example/v1/messages", "https://gateway.example/v1/messages"},
		{"full_slash", "https://gateway.example/v1/messages/", "https://gateway.example/v1/messages"},
		{"explicit_messages", "https://gateway.example/messages", "https://gateway.example/messages"},
		{"custom", "http://gateway.example/proxy/claude", "http://gateway.example/proxy/claude/messages"},
		{"custom_escaped", "https://gateway.example/proxy%2Fclaude", "https://gateway.example/proxy%2Fclaude/messages"},
		{"query_root", "https://gateway.example?route=claude&mode=1#settings", "https://gateway.example/v1/messages?route=claude&mode=1#settings"},
		{"query_full", "https://gateway.example/v1/messages?route=claude#settings", "https://gateway.example/v1/messages?route=claude#settings"},
		{"query_custom", "https://gateway.example/proxy?route=claude#settings", "https://gateway.example/proxy/messages?route=claude#settings"},
		{"zhipu_anthropic_sdk_base", "https://open.bigmodel.cn/api/anthropic", "https://open.bigmodel.cn/api/anthropic/v1/messages"},
		{"zhipu_anthropic_sdk_base_slash", "https://open.bigmodel.cn/api/anthropic/", "https://open.bigmodel.cn/api/anthropic/v1/messages"},
		{"vendor_anthropic_base", "https://api.deepseek.com/anthropic", "https://api.deepseek.com/anthropic/v1/messages"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := anthropicMessagesURL(tc.base)
			if err != nil || got != tc.want {
				t.Fatalf("endpoint = %q, err = %v; want %q", got, err, tc.want)
			}
		})
	}
}

func TestAnthropicStreamAndCompleteUseSameEndpoint(t *testing.T) {
	for _, tc := range []struct {
		name string
		base string
		want string
	}{
		{"root", "", "/v1/messages"},
		{"root_slash", "/", "/v1/messages"},
		{"v1", "/v1", "/v1/messages"},
		{"v1_slash", "/v1/", "/v1/messages"},
		{"full", "/v1/messages", "/v1/messages"},
		{"custom", "/proxy/claude", "/proxy/claude/messages"},
		{"escaped_custom", "/proxy%2Fclaude", "/proxy%2Fclaude/messages"},
		{"query_root", "/?route=claude#settings", "/v1/messages?route=claude"},
		{"query_full", "/v1/messages?route=claude#settings", "/v1/messages?route=claude"},
		{"query_custom", "/proxy?route=claude#settings", "/proxy/messages?route=claude"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, stream := range []bool{false, true} {
				t.Run(fmt.Sprintf("stream_%t", stream), func(t *testing.T) {
					seen := make(chan string, 1)
					server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
						seen <- r.RequestURI
						if r.Method != http.MethodPost || r.Header.Get("x-api-key") != "fixture-api-key" {
							t.Errorf("unexpected method or authentication headers")
						}
						var payload map[string]any
						if err := json.NewDecoder(r.Body).Decode(&payload); err != nil {
							t.Errorf("decode payload: %v", err)
						}
						if payload["stream"] != stream || payload["model"] != "configured-model" {
							t.Errorf("stream or model changed: %#v", payload)
						}
						if stream {
							w.Header().Set("Content-Type", "text/event-stream")
							fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"configured-model\"}}\n\n")
							fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n")
							fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
						} else {
							w.Header().Set("Content-Type", "application/json")
							fmt.Fprint(w, `{"model":"configured-model","content":[{"type":"text","text":"ok"}]}`)
						}
					}))
					defer server.Close()
					cfg := config.LLMConfig{BaseURL: server.URL + tc.base, Model: "configured-model", APIKey: "fixture-api-key", Stream: stream}
					provider := NewAnthropicProvider(cfg)
					messages := []ChatMessage{{Role: "user", Content: "ping"}}
					var turn *Turn
					var err error
					if stream {
						turn, err = provider.CompleteStream(context.Background(), messages, nil, nil)
					} else {
						turn, err = provider.Complete(context.Background(), messages, nil)
					}
					if err != nil || turn == nil || turn.Content != "ok" {
						t.Fatalf("turn = %#v, err = %v", turn, err)
					}
					if got := <-seen; got != tc.want {
						t.Fatalf("request URI = %q, want %q", got, tc.want)
					}
					if provider.Config != cfg {
						t.Fatal("endpoint building modified provider configuration")
					}
				})
			}
		})
	}
}

func TestAnthropicInvalidEndpointFailsBeforeTransport(t *testing.T) {
	for _, base := range []string{
		"gateway.example/v1",
		"/v1/messages",
		"ftp://gateway.example/v1",
		"http://",
		"http://:80/v1",
		"https://user:fixture-url-secret@gateway.example/v1",
		"https://gateway.example:invalid/v1",
		"https://gateway.example/%fixture-url-secret",
		"https://gateway.example/v1\nfixture-url-secret",
	} {
		for _, stream := range []bool{false, true} {
			provider := NewAnthropicProvider(config.LLMConfig{BaseURL: base, Model: "configured-model", APIKey: "fixture-api-key", Stream: stream})
			calls := 0
			provider.Client = &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
				calls++
				return nil, fmt.Errorf("invalid endpoint reached transport")
			})}
			var err error
			if stream {
				_, err = provider.CompleteStream(context.Background(), []ChatMessage{{Role: "user", Content: "ping"}}, nil, nil)
			} else {
				_, err = provider.Complete(context.Background(), []ChatMessage{{Role: "user", Content: "ping"}}, nil)
			}
			if err == nil || calls != 0 {
				t.Fatalf("invalid endpoint should fail before transport; stream=%t calls=%d err=%v", stream, calls, err)
			}
			if strings.Contains(err.Error(), "fixture-url-secret") || strings.Contains(err.Error(), "fixture-api-key") {
				t.Fatal("invalid endpoint error exposed credentials")
			}
		}
	}
}

func TestDecodeAnthropicHTTP200GatewayErrorEnvelope(t *testing.T) {
	for _, body := range []string{
		`{"code":500,"msg":"404 NOT_FOUND","success":false}`,
		`{"type":"error","error":{"type":"invalid_request_error","message":"bad model"}}`,
	} {
		turn, err := decodeAnthropicTurn([]byte(body))
		if err == nil || turn != nil {
			t.Fatalf("expected error for HTTP-200 gateway error body %s, got turn=%#v err=%v", body, turn, err)
		}
		if !strings.Contains(err.Error(), "NOT_FOUND") && !strings.Contains(err.Error(), "bad model") {
			t.Fatalf("error should surface gateway message, got %v", err)
		}
	}
}
