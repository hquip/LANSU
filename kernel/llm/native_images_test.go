package llm

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"xbai/config"
)

func nativeImageFixture(t *testing.T) VisionImage {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 3, 2))
	img.Set(1, 1, color.RGBA{R: 80, B: 200, A: 255})
	var b bytes.Buffer
	if err := png.Encode(&b, img); err != nil {
		t.Fatal(err)
	}
	return VisionImage{MIME: "image/png", Data: b.Bytes()}
}
func TestNativeImageProvidersSendActualWirePartsWithTools(t *testing.T) {
	for _, kind := range []string{"chat", "responses", "anthropic", "gemini"} {
		for _, stream := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s/stream=%t", kind, stream), func(t *testing.T) {
				picture := nativeImageFixture(t)
				encoded := base64.StdEncoding.EncodeToString(picture.Data)
				var calls atomic.Int32
				server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					calls.Add(1)
					var body map[string]any
					if json.NewDecoder(r.Body).Decode(&body) != nil {
						t.Error("invalid request JSON")
					}
					raw, _ := json.Marshal(body)
					if !bytes.Contains(raw, []byte(encoded)) {
						t.Error("actual image bytes missing from model request")
					}
					var top string
					switch kind {
					case "gemini":
						top = "contents"
					default:
						top = "messages"
					}
					if kind == "responses" {
						top = "input"
					}
					rows, _ := body[top].([]any)
					found := false
					for _, raw := range rows {
						row, _ := raw.(map[string]any)
						field := "content"
						if kind == "gemini" {
							field = "parts"
						}
						parts, _ := row[field].([]any)
						for _, item := range parts {
							part, _ := item.(map[string]any)
							switch kind {
							case "chat":
								if part["type"] == "image_url" {
									url, _ := part["image_url"].(map[string]any)
									found = url["url"] == "data:image/png;base64,"+encoded
								}
							case "responses":
								if part["type"] == "input_image" {
									found = part["image_url"] == "data:image/png;base64,"+encoded
								}
							case "anthropic":
								if part["type"] == "image" {
									source, _ := part["source"].(map[string]any)
									found = source["data"] == encoded && source["media_type"] == "image/png" && source["type"] == "base64"
								}
							case "gemini":
								if value, ok := part["inlineData"].(map[string]any); ok {
									found = value["data"] == encoded && value["mimeType"] == "image/png"
								}
							}
						}
					}
					if !found {
						t.Error("wire-specific native image part missing")
					}
					if stream {
						w.Header().Set("Content-Type", "text/event-stream")
						switch kind {
						case "chat":
							fmt.Fprint(w, "data: {\"model\":\"fixture\",\"choices\":[{\"delta\":{\"content\":\"seen\"}}]}\n\ndata: [DONE]\n\n")
						case "responses":
							fmt.Fprint(w, "event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"seen\"}\n\nevent: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"output_text\":\"seen\"}}\n\n")
						case "anthropic":
							fmt.Fprint(w, "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"seen\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
						case "gemini":
							fmt.Fprint(w, "data: {\"candidates\":[{\"content\":{\"role\":\"model\",\"parts\":[{\"text\":\"seen\"}]},\"finishReason\":\"STOP\"}]}\n\n")
						}
						return
					}
					w.Header().Set("Content-Type", "application/json")
					switch kind {
					case "chat":
						_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"role": "assistant", "content": "seen"}}}})
					case "responses":
						_ = json.NewEncoder(w).Encode(map[string]any{"output_text": "seen"})
					case "anthropic":
						_ = json.NewEncoder(w).Encode(map[string]any{"content": []any{map[string]any{"type": "text", "text": "seen"}}})
					case "gemini":
						_ = json.NewEncoder(w).Encode(map[string]any{"candidates": []any{map[string]any{"content": map[string]any{"parts": []any{map[string]any{"text": "seen"}}}}}})
					}
				}))
				defer server.Close()
				cfg := config.LLMConfig{Model: "fixture", BaseURL: server.URL, Stream: stream, MaxTokens: 64}
				var provider Provider
				switch kind {
				case "chat":
					cfg.WireAPI = "chat_completions"
					provider = NewOpenAICompatibleProvider(cfg)
				case "responses":
					cfg.WireAPI = "responses"
					provider = NewOpenAICompatibleProvider(cfg)
				case "anthropic":
					provider = NewAnthropicProvider(cfg)
				case "gemini":
					provider = NewGeminiProvider(cfg)
				}
				messages := []ChatMessage{{Role: "system", Content: "scope"}, {Role: "user", Content: "看看图片🖼️", Images: []VisionImage{picture}}, {Role: "assistant", ToolCalls: []ToolCall{{ID: "call", Name: "read", Arguments: `{}`}}}, {Role: "tool", ToolCallID: "call", Content: "local evidence"}}
				var turn *Turn
				var err error
				delta := ""
				if stream {
					turn, err = provider.(StreamingProvider).CompleteStream(context.Background(), messages, []ToolSpec{{Name: "read"}}, func(part StreamDelta) { delta += part.Content })
				} else {
					turn, err = provider.Complete(context.Background(), messages, []ToolSpec{{Name: "read"}})
				}
				if err != nil || turn.Content != "seen" || calls.Load() != 1 || stream && delta != "seen" {
					t.Fatal("native image request failed", turn, err, calls.Load(), delta)
				}
			})
		}
	}
}
func TestNativeImagesValidateBeforeHTTPAndDoNotFallbackOnUnsupportedModel(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(400)
		fmt.Fprint(w, `{"error":{"message":"model does not support image content"}}`)
	}))
	defer server.Close()
	provider := NewOpenAICompatibleProvider(config.LLMConfig{BaseURL: server.URL, Model: "text-only"})
	image := nativeImageFixture(t)
	for _, bad := range []ChatMessage{{Role: "assistant", Images: []VisionImage{image}}, {Role: "user", Images: []VisionImage{{MIME: "image/jpeg", Data: image.Data}}}, {Role: "user", Images: []VisionImage{{MIME: "image/png", Data: []byte("bad")}}}} {
		if _, err := provider.Complete(context.Background(), []ChatMessage{bad}, nil); err == nil {
			t.Fatal("bad native image accepted")
		}
	}
	if calls.Load() != 0 {
		t.Fatal("invalid bytes uploaded before validation")
	}
	if _, err := provider.Complete(context.Background(), []ChatMessage{{Role: "user", Content: "selected image", Images: []VisionImage{image}}}, nil); err == nil || !strings.Contains(err.Error(), "does not support image") {
		t.Fatal("unsupported image model did not fail explicitly", err)
	}
	if calls.Load() != 1 {
		t.Fatal("image failure was silently retried as text")
	}
	plain := toolMessagesPayload([]ChatMessage{{Role: "user", Content: "plain"}})
	if _, ok := plain[0]["content"].(string); !ok {
		t.Fatal("no-image request wire changed")
	}
	oversize := []ChatMessage{}
	for i := 0; i < 17; i++ {
		oversize = append(oversize, ChatMessage{Role: "user", Images: []VisionImage{image}})
	}
	if err := ValidateChatImages(oversize); err == nil {
		t.Fatal("native history image-count budget bypassed")
	}
	if err := ValidateChatImages([]ChatMessage{{Role: "user", Images: []VisionImage{{MIME: "image/png", Data: make([]byte, MaxNativeImageContextBytes+1)}}}}); err == nil {
		t.Fatal("native history byte budget bypassed")
	}
}
