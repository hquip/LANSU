package llm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"xbai/config"
)

func TestStreamWatchdogKeepsAliveAcrossChunksAndFailsOnIdle(t *testing.T) {
	// 1. Active stream delivering chunks every 60ms across 300ms MUST NOT trip a 140ms idle timeout.
	wd := newStreamWatchdogDurations(context.Background(), 140*time.Millisecond, 140*time.Millisecond, 2*time.Second)
	defer wd.Stop()

	for i := 0; i < 5; i++ {
		time.Sleep(60 * time.Millisecond)
		wd.Touch()
		if err := wd.Context().Err(); err != nil {
			t.Fatalf("watchdog tripped while stream was actively ticking (step %d): %v", i, wd.Err(err))
		}
	}

	// 2. Once stream goes silent past idleDur (140ms), watchdog fires with DeadlineExceeded + idle diagnostic.
	time.Sleep(220 * time.Millisecond)
	err := wd.Err(wd.Context().Err())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on idle stall, got %v", err)
	}
	if !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("expected diagnostic idle timeout message, got %q", err.Error())
	}
}

func TestReadSSEOnlyCountsNonemptyDataAsProgress(t *testing.T) {
	wd := newStreamWatchdog(context.Background(), 0)
	defer wd.Stop()
	ctx := withStreamWatchdog(wd.Context(), wd)

	heartbeats := ": ping\r\n\r\nevent: heartbeat\n\nevent: heartbeat\ndata:\ndata:  \t\n\n"
	err := readSSE(ctx, strings.NewReader(heartbeats), func(event, data string) error {
		t.Fatalf("unexpected heartbeat event: %q %q", event, data)
		return nil
	})
	if err != nil || wd.firstByte.Load() {
		t.Fatalf("heartbeats counted as progress: firstByte=%v, err=%v", wd.firstByte.Load(), err)
	}

	called := false
	err = readSSE(ctx, strings.NewReader(heartbeats+"data: {\"value\":\ndata: 1}\n\n"), func(event, data string) error {
		called = true
		if !wd.firstByte.Load() || event != "" || data != "{\"value\":\n1}" {
			t.Fatalf("unexpected data event: progress=%v, event=%q, data=%q", wd.firstByte.Load(), event, data)
		}
		return nil
	})
	if err != nil || !called {
		t.Fatalf("data event not dispatched: called=%v, err=%v", called, err)
	}
}

func TestProviderStreamsTimeOutDespiteSSEHeartbeatComments(t *testing.T) {
	for _, tc := range []struct{ provider, wire string }{
		{"openai", "chat_completions"},
		{"openai", "responses"},
		{"anthropic", "anthropic_messages"},
		{"google", "google_generative"},
	} {
		t.Run(tc.wire, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "text/event-stream")
				ticker := time.NewTicker(50 * time.Millisecond)
				defer ticker.Stop()
				for {
					if _, err := fmt.Fprint(w, ": heartbeat\n\n"); err != nil {
						return
					}
					w.(http.Flusher).Flush()
					select {
					case <-r.Context().Done():
						return
					case <-ticker.C:
					}
				}
			}))
			defer srv.Close()

			p, ok := NewProvider(config.LLMConfig{
				Provider:       tc.provider,
				WireAPI:        tc.wire,
				BaseURL:        srv.URL,
				Model:          "test-model",
				Stream:         true,
				TimeoutSeconds: 1,
			}).(StreamingProvider)
			if !ok {
				t.Fatal("configured provider does not support streaming")
			}
			_, err := p.CompleteStream(context.Background(), []ChatMessage{UserText("hi")}, nil, nil)
			if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "idle timeout") {
				t.Fatalf("expected an idle timeout despite heartbeat comments, got %v", err)
			}
		})
	}
}

func TestAnthropicStreamSurvivesBeyondInitialTimeoutWhileChunksFlow(t *testing.T) {
	// Server emits 4 SSE chunks spaced 450ms apart (~1.8s total) while TimeoutSeconds=1
	// (so firstByte/idle=1s, hardCap=4s). A rigid 1s total timeout would fail; idle-resetting watchdog succeeds!
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		flusher, _ := w.(http.Flusher)
		chunks := []string{
			"event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-test\",\"usage\":{\"input_tokens\":10}}}\n\n",
			"event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"\"}}\n\n",
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"hello \"}}\n\n",
			"event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"index\":0,\"delta\":{\"type\":\"text_delta\",\"text\":\"world\"}}\n\n",
			"event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":4}}\n\n",
			"event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n",
		}
		for i, c := range chunks {
			if i > 0 {
				time.Sleep(350 * time.Millisecond)
			}
			_, _ = fmt.Fprint(w, c)
			if flusher != nil {
				flusher.Flush()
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
		TimeoutSeconds: 1,
	})
	p.Client = srv.Client()

	turn, err := p.CompleteStream(context.Background(), []ChatMessage{{Role: RoleUser, Content: "hi"}}, nil, nil)
	if err != nil {
		t.Fatalf("active SSE stream should survive past 1s via idle reset, got err: %v", err)
	}
	if turn == nil || turn.Content != "hello world" {
		t.Fatalf("unexpected turn: %+v", turn)
	}
}

func TestServiceRetriesFirstByteDeadlineExceededBeforeResponseStarts(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		if n == 1 {
			// Stall past 1s before sending headers -> triggers first-byte timeout (!started).
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			return
		}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-test\"}}\n\n")
		_, _ = fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"recovered\"}}\n\n")
		_, _ = fmt.Fprint(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"}}\n\n")
		_, _ = fmt.Fprint(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	}))
	defer srv.Close()

	svc, err := NewService(ServiceConfig{
		Format:         FormatAnthropic,
		BaseURL:        srv.URL,
		APIKey:         "test-key",
		Model:          "claude-test",
		HTTPClient:     srv.Client(),
		TimeoutSeconds: 1,
		MaxRetries:     2,
		RetryInterval:  50 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	}

	var gotText string
	var gotErr error
	for ev, err := range svc.Stream(context.Background(), CompletionRequest{
		Messages: []ChatMessage{UserText("ping")},
	}) {
		if err != nil {
			gotErr = err
			break
		}
		if ev.Type == SETextDelta {
			gotText += ev.Text
		}
	}
	if gotErr != nil {
		t.Fatalf("expected retry to recover after first-byte timeout, got err: %v", gotErr)
	}
	if attempts.Load() != 2 || gotText != "recovered" {
		t.Fatalf("expected 2 attempts and text=recovered, got attempts=%d text=%q", attempts.Load(), gotText)
	}
}
