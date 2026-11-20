package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"image"
	"image/color"
	"image/png"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xbai/config"
)

func testVisionPNG(t *testing.T) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, 2, 1))
	img.Set(0, 0, color.RGBA{R: 255, A: 255})
	var data bytes.Buffer
	if err := png.Encode(&data, img); err != nil {
		t.Fatal(err)
	}
	return data.Bytes()
}

func TestVisionProviderImageWireFormats(t *testing.T) {
	for _, route := range []struct{ provider, wire, path string }{{"openai", "chat_completions", "/gateway/chat/completions"}, {"openai", "responses", "/gateway/responses"}, {"anthropic", "anthropic_messages", "/gateway/messages"}, {"google", "google_generative", "/gateway/models/vision-fixture:generateContent"}} {
		t.Run(route.wire, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != route.path {
					t.Errorf("endpoint=%s want=%s", r.URL.Path, route.path)
				}
				if r.URL.RawQuery != "" {
					t.Error("key in URL")
				}
				var request map[string]any
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Error(err)
				}
				var part map[string]any
				switch route.wire {
				case "anthropic_messages":
					if r.Header.Get("x-api-key") != "fixture-key" || r.Header.Get("anthropic-version") == "" {
						t.Error("anthropic headers")
					}
					part = request["messages"].([]any)[0].(map[string]any)["content"].([]any)[0].(map[string]any)
					source := part["source"].(map[string]any)
					if part["type"] != "image" || source["type"] != "base64" || source["media_type"] != "image/png" || source["data"] == "" {
						t.Error(part)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"content": []any{map[string]any{"type": "text", "text": "Visible local fixture image"}}})
				case "google_generative":
					if r.Header.Get("x-goog-api-key") != "fixture-key" {
						t.Error("gemini headers")
					}
					part = request["contents"].([]any)[0].(map[string]any)["parts"].([]any)[0].(map[string]any)
					source := part["inlineData"].(map[string]any)
					if source["mimeType"] != "image/png" || source["data"] == "" {
						t.Error(part)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"candidates": []any{map[string]any{"content": map[string]any{"parts": []any{map[string]any{"text": "Visible local fixture image"}}}}}})
				case "responses":
					if r.Header.Get("Authorization") != "Bearer fixture-key" {
						t.Error("OpenAI headers")
					}
					part = request["input"].([]any)[0].(map[string]any)["content"].([]any)[1].(map[string]any)
					if part["type"] != "input_image" || !strings.HasPrefix(part["image_url"].(string), "data:image/png;base64,") {
						t.Error(part)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"output": []any{map[string]any{"type": "message", "content": []any{map[string]any{"type": "output_text", "text": "Visible local fixture image"}}}}})
				default:
					if r.Header.Get("Authorization") != "Bearer fixture-key" {
						t.Error("OpenAI headers")
					}
					part = request["messages"].([]any)[0].(map[string]any)["content"].([]any)[1].(map[string]any)
					if part["type"] != "image_url" || !strings.HasPrefix(part["image_url"].(map[string]any)["url"].(string), "data:image/png;base64,") {
						t.Error(part)
					}
					_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": map[string]any{"content": "Visible local fixture image"}}}})
				}
			}))
			defer srv.Close()
			cfg := config.LLMConfig{Provider: route.provider, WireAPI: route.wire, Model: "vision-fixture", BaseURL: srv.URL + "/gateway", APIKey: "fixture-key"}
			answer, err := AnalyzeVision(context.Background(), cfg, "Read visible text", []VisionImage{{MIME: "image/png", Data: testVisionPNG(t)}})
			if err != nil || answer != "Visible local fixture image" {
				t.Fatalf("answer=%q err=%v", answer, err)
			}
		})
	}
}

func TestVisionRejectsInvalidImagesBeforeNetwork(t *testing.T) {
	for _, data := range [][]byte{nil, []byte(`<svg xmlns="http://www.w3.org/2000/svg"></svg>`), make([]byte, MaxVisionImageBytes+1), testVisionPNG(t)[:25]} {
		if _, err := InspectVisionImage(data); err == nil {
			t.Fatalf("invalid image accepted length=%d", len(data))
		}
	}
	if _, err := AnalyzeVision(context.Background(), config.LLMConfig{Model: "fixture", Provider: "openai", BaseURL: "http://127.0.0.1:1"}, "read", []VisionImage{{MIME: "image/jpeg", Data: testVisionPNG(t)}}); err == nil || !strings.Contains(err.Error(), "MIME") {
		t.Fatal(err)
	}
}

func TestVisionCancellationRedirectionBoundsAndRedaction(t *testing.T) {
	data := testVisionPNG(t)
	t.Run("cancel", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _ = io.Copy(io.Discard, r.Body)
			close(started)
			select {
			case <-r.Context().Done():
			case <-release:
			}
		}))
		defer func() { close(release); srv.Close() }()
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			_, err := AnalyzeVision(ctx, config.LLMConfig{Provider: "openai", WireAPI: "chat_completions", Model: "fixture", BaseURL: srv.URL}, "describe", []VisionImage{{MIME: "image/png", Data: data}})
			done <- err
		}()
		select {
		case <-started:
		case <-time.After(3 * time.Second):
			t.Fatal("no request")
		}
		cancel()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatal(err)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("vision cancellation hung")
		}
	})
	t.Run("no credential redirect", func(t *testing.T) {
		var redirected atomic.Int32
		destination := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { redirected.Add(1) }))
		defer destination.Close()
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, destination.URL, 307) }))
		defer srv.Close()
		_, err := AnalyzeVision(context.Background(), config.LLMConfig{Provider: "openai", WireAPI: "chat_completions", Model: "fixture", BaseURL: srv.URL, APIKey: "fixture-secret"}, "read", []VisionImage{{MIME: "image/png", Data: data}})
		if err == nil || redirected.Load() != 0 {
			t.Fatalf("redirect=%d err=%v", redirected.Load(), err)
		}
	})
	for _, kind := range []string{"large", "redact", "empty"} {
		t.Run(kind, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				switch kind {
				case "large":
					_, _ = io.WriteString(w, strings.Repeat("x", 1<<20+20))
				case "redact":
					w.WriteHeader(400)
					_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]any{"message": "vision unsupported; supplied fixture-secret"}})
				default:
					_, _ = io.WriteString(w, `{"choices":[]}`)
				}
			}))
			defer srv.Close()
			_, err := AnalyzeVision(context.Background(), config.LLMConfig{Provider: "openai", WireAPI: "chat_completions", Model: "fixture", BaseURL: srv.URL, APIKey: "fixture-secret"}, "read", []VisionImage{{MIME: "image/png", Data: data}})
			if err == nil || strings.Contains(err.Error(), "fixture-secret") {
				t.Fatal(err)
			}
			if kind == "redact" && !strings.Contains(err.Error(), "[REDACTED]") {
				t.Fatal(err)
			}
		})
	}
}
