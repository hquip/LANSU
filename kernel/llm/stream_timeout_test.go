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
	// 1. Active stream delivering chunks every 70ms across 490ms MUST NOT trip a 350ms idle timeout.
	wd := newStreamWatchdogDurations(context.Background(), 350*time.Millisecond, 350*time.Millisecond, 5*time.Second)
	defer wd.Stop()

	for i := 0; i < 7; i++ {
		time.Sleep(70 * time.Millisecond)
		wd.Touch()
		if err := wd.Context().Err(); err != nil {
			t.Fatalf("watchdog tripped while stream was actively ticking (step %d): %v", i, wd.Err(err))
		}
	}

	// 2. Once stream goes silent past idleDur (350ms), watchdog fires with DeadlineExceeded + idle diagnostic.
	select {
	case <-wd.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("watchdog did not trip after stream went idle")
	}
	err := wd.Err(wd.Context().Err())
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected context.DeadlineExceeded on idle stall, got %v", err)
	}
	if !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("expected diagnostic idle timeout message, got %q", err.Error())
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

func TestNewStreamWatchdogRespectsExtendedThinkingDefaults(t *testing.T) {
	wDef := newStreamWatchdog(context.Background(), 0)
	defer wDef.Stop()
	if wDef.idleDur < 240*time.Second {
		t.Fatalf("expected default stream idle timeout >= 240s, got %s", wDef.idleDur)
	}
	wCustom := newStreamWatchdog(context.Background(), 300)
	defer wCustom.Stop()
	if wCustom.idleDur != 300*time.Second {
		t.Fatalf("expected custom 300s timeout honored for idle watchdog, got %s", wCustom.idleDur)
	}
	wFast := newStreamWatchdog(context.Background(), 1)
	defer wFast.Stop()
	if wFast.idleDur != 1*time.Second {
		t.Fatalf("expected short 1s test timeout honored, got %s", wFast.idleDur)
	}
}

func TestStreamIdleCapShortensFirstByteAndIdleOnly(t *testing.T) {
	ctx := WithStreamIdleCap(context.Background(), 90*time.Second)
	w := newStreamWatchdog(ctx, 0)
	defer w.Stop()
	if w.idleDur != 90*time.Second {
		t.Fatalf("expected capped idle 90s, got %s", w.idleDur)
	}
	if w.maxDur != defaultStreamMaxDuration {
		t.Fatalf("cap must not change max duration, got %s", w.maxDur)
	}
	short := newStreamWatchdog(WithStreamIdleCap(context.Background(), time.Minute), 10)
	defer short.Stop()
	if short.idleDur != 10*time.Second {
		t.Fatalf("cap must never raise a shorter configured timeout, got %s", short.idleDur)
	}
	if WithStreamIdleCap(context.Background(), 0) != context.Background() || StreamIdleCap(context.Background()) != 0 {
		t.Fatal("non-positive cap must be a no-op")
	}
}

func TestStreamIdleCapFailsStalledStreamFast(t *testing.T) {
	w := newStreamWatchdog(WithStreamFirstByteCap(context.Background(), 50*time.Millisecond), 0)
	defer w.Stop()
	select {
	case <-w.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("capped watchdog did not fire")
	}
	if err := w.Err(context.Canceled); err == nil || !strings.Contains(err.Error(), "first-byte timeout") {
		t.Fatalf("unexpected cause: %v", err)
	}
}

func TestStreamFirstByteAndIdleCapsAreIndependent(t *testing.T) {
	idleOnly := newStreamWatchdog(WithStreamIdleCap(context.Background(), 90*time.Second), 0)
	defer idleOnly.Stop()
	if idleOnly.idleDur != 90*time.Second {
		t.Fatalf("idle cap not applied: %s", idleOnly.idleDur)
	}
	select {
	case <-idleOnly.Context().Done():
		t.Fatal("idle cap must not shorten first-byte wait")
	case <-time.After(50 * time.Millisecond):
	}
	ctx := WithStreamFirstByteCap(WithStreamIdleCap(context.Background(), 40*time.Millisecond), 2*time.Second)
	w := newStreamWatchdog(ctx, 0)
	defer w.Stop()
	time.Sleep(100 * time.Millisecond)
	if w.Context().Err() != nil {
		t.Fatal("first-byte wait must use the looser first-byte cap")
	}
	w.Touch()
	select {
	case <-w.Context().Done():
	case <-time.After(2 * time.Second):
		t.Fatal("idle cap did not fire after first byte")
	}
	if err := w.Err(context.Canceled); err == nil || !strings.Contains(err.Error(), "idle timeout") {
		t.Fatalf("expected idle timeout, got %v", err)
	}
	if WithStreamFirstByteCap(context.Background(), 0) != context.Background() || StreamFirstByteCap(context.Background()) != 0 {
		t.Fatal("non-positive first-byte cap must be a no-op")
	}
}

func TestServiceRetriesHeadersOnlyFirstByteTimeout(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := attempts.Add(1)
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		if n == 1 {
			// Gateway flushed 200 SSE headers early, then hung with zero events.
			select {
			case <-r.Context().Done():
			case <-time.After(3 * time.Second):
			}
			return
		}
		_, _ = fmt.Fprint(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"model\":\"claude-test\"}}\n\n")
		_, _ = fmt.Fprint(w, "event: content_block_start\ndata: {\"type\":\"content_block_start\",\"index\":0,\"content_block\":{\"type\":\"text\",\"text\":\"recovered-after-headers-stall\"}}\n\n")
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
		MaxRetries:     3,
		RetryInterval:  20 * time.Millisecond,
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
		t.Fatalf("expected retry to recover after headers-only first-byte timeout, got err: %v", gotErr)
	}
	if attempts.Load() != 2 || gotText != "recovered-after-headers-stall" {
		t.Fatalf("expected 2 attempts and recovered text, got attempts=%d text=%q", attempts.Load(), gotText)
	}
}
