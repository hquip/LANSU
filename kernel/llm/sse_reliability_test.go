package llm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"xbai/config"
)

func TestOpenAIChatStreamHeartbeatsDoNotResetIdleTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		ticker := time.NewTicker(120 * time.Millisecond)
		defer ticker.Stop()
		frames := []string{
			": keepalive\n\n",
			"\n",
			"data: {\"choices\":[]}\n\n",
			"data: {\"id\":\"hb\",\"model\":\"gpt-test\",\"choices\":[{\"index\":0,\"delta\":{}}]}\n\n",
		}
		for i := 0; ; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				_, _ = fmt.Fprint(w, frames[i%len(frames)])
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	}))
	defer srv.Close()

	p := &OpenAICompatibleProvider{
		Config: config.LLMConfig{
			Provider:       "openai",
			WireAPI:        "chat_completions",
			BaseURL:        srv.URL,
			APIKey:         "test-key",
			Model:          "gpt-test",
			Stream:         true,
			TimeoutSeconds: 1, // idle=1s, max=4s
		},
		Client: srv.Client(),
	}
	start := time.Now()
	_, err := p.CompleteStream(context.Background(), []ChatMessage{{Role: RoleUser, Content: "hi"}}, nil, nil)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("expected idle timeout DeadlineExceeded, got %v (elapsed=%s)", err, elapsed)
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("heartbeats extended stream toward max duration: elapsed=%s", elapsed)
	}
}

func TestAnthropicStreamPingDoesNotResetIdleTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		_, _ = fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-test\"}}\n\n")
		if flusher != nil {
			flusher.Flush()
		}
		ticker := time.NewTicker(120 * time.Millisecond)
		defer ticker.Stop()
		frames := []string{
			"event: ping\ndata: {\"type\":\"ping\"}\n\n",
			": comment heartbeat\n\n",
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"\"}}\n\n",
		}
		for i := 0; ; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				_, _ = fmt.Fprint(w, frames[i%len(frames)])
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	}))
	defer srv.Close()

	p := NewAnthropicProvider(config.LLMConfig{
		Provider:       "anthropic",
		BaseURL:        srv.URL,
		APIKey:         "test-key",
		Model:          "claude-test",
		Stream:         true,
		TimeoutSeconds: 1, // idle=1s, max=4s
	})
	p.Client = srv.Client()
	start := time.Now()
	_, err := p.CompleteStream(context.Background(), []ChatMessage{{Role: RoleUser, Content: "hi"}}, nil, nil)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("expected idle timeout DeadlineExceeded, got %v (elapsed=%s)", err, elapsed)
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("anthropic ping extended stream toward max duration: elapsed=%s", elapsed)
	}
}

func TestOpenAIResponsesStreamKeepaliveDoesNotResetIdleTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		ticker := time.NewTicker(120 * time.Millisecond)
		defer ticker.Stop()
		frames := []string{
			": keepalive\n\n",
			"event: response.in_progress\ndata: {\"type\":\"response.in_progress\"}\n\n",
			"event: response.output_text.delta\ndata: {\"type\":\"response.output_text.delta\",\"delta\":\"\"}\n\n",
		}
		for i := 0; ; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				_, _ = fmt.Fprint(w, frames[i%len(frames)])
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	}))
	defer srv.Close()

	p := &OpenAICompatibleProvider{
		Config: config.LLMConfig{
			Provider:       "openai",
			WireAPI:        "responses",
			BaseURL:        srv.URL,
			APIKey:         "test-key",
			Model:          "gpt-5",
			Stream:         true,
			TimeoutSeconds: 1,
		},
		Client: srv.Client(),
	}
	start := time.Now()
	_, err := p.CompleteStream(context.Background(), []ChatMessage{{Role: RoleUser, Content: "hi"}}, nil, nil)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("expected idle timeout DeadlineExceeded, got %v (elapsed=%s)", err, elapsed)
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("responses keepalive extended stream toward max duration: elapsed=%s", elapsed)
	}
}

func TestGeminiStreamEmptyCandidatesDoNotResetIdleTimeout(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		if flusher != nil {
			flusher.Flush()
		}
		ticker := time.NewTicker(120 * time.Millisecond)
		defer ticker.Stop()
		frames := []string{
			": ping\n\n",
			"data: {\"candidates\":[]}\n\n",
			"data: {\"candidates\":[{\"index\":0,\"content\":{\"parts\":[{\"text\":\"\"}]}}]}\n\n",
		}
		for i := 0; ; i++ {
			select {
			case <-r.Context().Done():
				return
			case <-ticker.C:
				_, _ = fmt.Fprint(w, frames[i%len(frames)])
				if flusher != nil {
					flusher.Flush()
				}
			}
		}
	}))
	defer srv.Close()

	p := NewGeminiProvider(config.LLMConfig{
		Provider:       "google",
		BaseURL:        srv.URL,
		APIKey:         "test-key",
		Model:          "gemini-2.5-flash",
		Stream:         true,
		TimeoutSeconds: 1,
	})
	p.Client = srv.Client()
	start := time.Now()
	_, err := p.CompleteStream(context.Background(), []ChatMessage{{Role: RoleUser, Content: "hi"}}, nil, nil)
	elapsed := time.Since(start)
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("expected idle timeout DeadlineExceeded, got %v (elapsed=%s)", err, elapsed)
	}
	if elapsed >= 3*time.Second {
		t.Fatalf("gemini heartbeats extended stream toward max duration: elapsed=%s", elapsed)
	}
}

func TestReadSSEBoundedRejectsOversizedMultiLineEvent(t *testing.T) {
	// Many short data lines without a blank line delimiter must trip maxEventBytes.
	var oversized strings.Builder
	for i := 0; i < 40; i++ {
		oversized.WriteString("data: ")
		oversized.WriteString(strings.Repeat("x", 32))
		oversized.WriteByte('\n')
	}
	err := readSSEBounded(strings.NewReader(oversized.String()), 512, func(event, data string) error {
		t.Fatalf("oversized event should not be dispatched (got %d bytes)", len(data))
		return nil
	})
	if err == nil || !strings.Contains(err.Error(), "exceeds 512 bytes") {
		t.Fatalf("expected sse event size limit error, got %v", err)
	}

	// Separate events each under the limit must succeed even when combined total exceeds it.
	var multi strings.Builder
	for i := 0; i < 10; i++ {
		multi.WriteString("data: ")
		multi.WriteString(strings.Repeat("a", 100))
		multi.WriteString("\n\n")
	}
	count := 0
	if err := readSSEBounded(strings.NewReader(multi.String()), 256, func(event, data string) error {
		if len(data) != 100 {
			t.Fatalf("unexpected event len=%d", len(data))
		}
		count++
		return nil
	}); err != nil {
		t.Fatalf("expected separate events under limit to succeed, got %v", err)
	}
	if count != 10 {
		t.Fatalf("got %d events, want 10", count)
	}
}
