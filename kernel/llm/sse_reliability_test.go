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
	if !errors.Is(err, context.DeadlineExceeded) || !(strings.Contains(err.Error(), "idle timeout") || strings.Contains(err.Error(), "first-byte timeout")) {
		t.Fatalf("expected stream timeout DeadlineExceeded, got %v (elapsed=%s)", err, elapsed)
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
	if !errors.Is(err, context.DeadlineExceeded) || !(strings.Contains(err.Error(), "idle timeout") || strings.Contains(err.Error(), "first-byte timeout")) {
		t.Fatalf("expected stream timeout DeadlineExceeded, got %v (elapsed=%s)", err, elapsed)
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
	// Keepalives carry no model data: the stream times out in whichever phase it is in, never extended.
	if !errors.Is(err, context.DeadlineExceeded) || !(strings.Contains(err.Error(), "idle timeout") || strings.Contains(err.Error(), "first-byte timeout")) {
		t.Fatalf("expected stream timeout DeadlineExceeded, got %v (elapsed=%s)", err, elapsed)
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
	// Empty candidates carry no model data, so the stream is still waiting for its first byte.
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "first-byte timeout") {
		t.Fatalf("expected first-byte timeout DeadlineExceeded, got %v (elapsed=%s)", err, elapsed)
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

func TestAnthropicStreamHeadersDoNotSwitchFirstByteToIdle(t *testing.T) {
	newSrv := func(bodyAfter time.Duration) *httptest.Server {
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			select {
			case <-time.After(bodyAfter):
			case <-r.Context().Done():
				return
			}
			_, _ = fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-test\"}}\n\n"+
				"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n"+
				"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"ok\"}}\n\n"+
				"event: content_block_stop\ndata: {\"type\":\"content_block_stop\",\"index\":0}\n\n"+
				"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n"+
				"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		}))
	}
	run := func(srv *httptest.Server, ctx context.Context) error {
		p := NewAnthropicProvider(config.LLMConfig{Provider: "anthropic", BaseURL: srv.URL, APIKey: "k", Model: "claude-test", Stream: true})
		p.Client = srv.Client()
		_, err := p.CompleteStream(ctx, []ChatMessage{{Role: RoleUser, Content: "hi"}}, nil, nil)
		return err
	}
	caps := WithStreamFirstByteCap(WithStreamIdleCap(context.Background(), 100*time.Millisecond), 2*time.Second)
	slow := newSrv(400 * time.Millisecond)
	defer slow.Close()
	if err := run(slow, caps); err != nil {
		t.Fatalf("headers flushed early must keep the first-byte budget, got %v", err)
	}
	silent := newSrv(time.Hour)
	defer silent.Close()
	start := time.Now()
	err := run(silent, WithStreamFirstByteCap(WithStreamIdleCap(context.Background(), 100*time.Millisecond), 300*time.Millisecond))
	if err == nil || !strings.Contains(err.Error(), "first-byte timeout") || time.Since(start) > 2*time.Second {
		t.Fatalf("expected first-byte timeout after headers-only response, got %v in %s", err, time.Since(start))
	}
}
