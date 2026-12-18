package llm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrStreamFirstByteTimeout is wrapped into errors raised when an upstream LLM
// stream sends no model progress events before the first-byte watchdog fires
// (including gateways that flush HTTP 200 SSE headers early and then hang).
var ErrStreamFirstByteTimeout = errors.New("llm stream first-byte timeout")

// IsStreamFirstByteTimeout reports whether err represents a pre-progress
// first-byte timeout from the stream watchdog (guaranteed zero emitted model
// bytes/tool deltas, so safe to retry or fail over).
func IsStreamFirstByteTimeout(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrStreamFirstByteTimeout) {
		return true
	}
	return errors.Is(err, context.DeadlineExceeded) &&
		strings.Contains(strings.ToLower(err.Error()), "first-byte timeout")
}

const (
	// defaultCompleteTimeoutSeconds is the default wall-clock timeout for a
	// non-streaming LLM completion (raised from 120s to accommodate long-context
	// and extended-thinking models).
	defaultCompleteTimeoutSeconds = 300

	// Streaming timeout defaults: wait up to 90s for the first real SSE progress
	// event so hung/congested gateways fail fast and retry or fail over, then
	// reset a 240s idle watchdog on every incoming chunk up to a 20-minute hard
	// cap so extended-thinking models and buffering gateways do not prematurely
	// abort active reasoning turns.
	defaultStreamFirstByteTimeout = 90 * time.Second
	defaultStreamIdleTimeout      = 240 * time.Second
	defaultStreamMaxDuration      = 1200 * time.Second
)

func resolveCompleteTimeout(timeoutSeconds int) time.Duration {
	if timeoutSeconds <= 0 {
		return time.Duration(defaultCompleteTimeoutSeconds) * time.Second
	}
	return time.Duration(timeoutSeconds) * time.Second
}

type streamWatchdog struct {
	ctx       context.Context
	cancel    context.CancelCauseFunc
	idleDur   time.Duration
	maxDur    time.Duration
	firstByte atomic.Bool

	mu        sync.Mutex
	stopped   bool
	idleTimer *time.Timer
	maxTimer  *time.Timer
}

func newStreamWatchdog(parent context.Context, timeoutSeconds int) *streamWatchdog {
	firstByteDur := defaultStreamFirstByteTimeout
	idleDur := defaultStreamIdleTimeout
	maxDur := defaultStreamMaxDuration

	if timeoutSeconds > 0 {
		firstByteDur = time.Duration(timeoutSeconds) * time.Second
		idleDur = firstByteDur
		if idleDur > 600*time.Second {
			idleDur = 600 * time.Second
		}
		maxDur = firstByteDur * 4
		if maxDur < defaultStreamMaxDuration && firstByteDur >= 60*time.Second {
			maxDur = defaultStreamMaxDuration
		}
	}
	if limit := StreamFirstByteCap(parent); limit > 0 {
		firstByteDur = min(firstByteDur, limit)
	}
	if limit := StreamIdleCap(parent); limit > 0 {
		idleDur = min(idleDur, limit)
	}
	return newStreamWatchdogDurations(parent, firstByteDur, idleDur, maxDur)
}

type streamIdleCapKey struct{}

// WithStreamIdleCap lowers the in-stream idle watchdog (the wait between two
// chunks once the stream has started producing data) of every stream started
// under ctx to at most limit, so a mid-response stall fails fast and can be
// retried. It does NOT shorten the first-byte wait — use WithStreamFirstByteCap
// for that — so a slow initial token is not killed as aggressively as a stall.
// The overall max-duration cap is unchanged; limit <= 0 is a no-op.
func WithStreamIdleCap(ctx context.Context, limit time.Duration) context.Context {
	if limit <= 0 {
		return ctx
	}
	return context.WithValue(ctx, streamIdleCapKey{}, limit)
}

// StreamIdleCap returns the cap set by WithStreamIdleCap, or 0.
func StreamIdleCap(ctx context.Context) time.Duration {
	if ctx == nil {
		return 0
	}
	limit, _ := ctx.Value(streamIdleCapKey{}).(time.Duration)
	return limit
}

type streamFirstByteCapKey struct{}

// WithStreamFirstByteCap lowers the first-byte watchdog (the wait for the first
// response byte before any model data has arrived) of every stream started
// under ctx to at most limit, independently of the in-stream idle cap. This
// lets a caller keep a tight idle cap for fast mid-stream stall recovery while
// granting a more generous budget for a slow gateway first token. limit <= 0 is
// a no-op.
func WithStreamFirstByteCap(ctx context.Context, limit time.Duration) context.Context {
	if limit <= 0 {
		return ctx
	}
	return context.WithValue(ctx, streamFirstByteCapKey{}, limit)
}

// StreamFirstByteCap returns the cap set by WithStreamFirstByteCap, or 0.
func StreamFirstByteCap(ctx context.Context) time.Duration {
	if ctx == nil {
		return 0
	}
	limit, _ := ctx.Value(streamFirstByteCapKey{}).(time.Duration)
	return limit
}

func newStreamWatchdogDurations(parent context.Context, firstByteDur, idleDur, maxDur time.Duration) *streamWatchdog {
	if firstByteDur <= 0 {
		firstByteDur = defaultStreamFirstByteTimeout
	}
	if idleDur <= 0 {
		idleDur = defaultStreamIdleTimeout
	}
	if maxDur < firstByteDur {
		maxDur = firstByteDur
	}
	ctx, cancel := context.WithCancelCause(parent)
	w := &streamWatchdog{
		ctx:     ctx,
		cancel:  cancel,
		idleDur: idleDur,
		maxDur:  maxDur,
	}
	w.idleTimer = time.AfterFunc(firstByteDur, func() {
		if w.firstByte.Load() {
			w.cancel(fmt.Errorf("llm stream idle timeout (%s without data): %w", idleDur, context.DeadlineExceeded))
		} else {
			w.cancel(fmt.Errorf("%w (%s): %w", ErrStreamFirstByteTimeout, firstByteDur, context.DeadlineExceeded))
		}
	})
	w.maxTimer = time.AfterFunc(maxDur, func() {
		w.cancel(fmt.Errorf("llm stream max duration (%s) exceeded: %w", maxDur, context.DeadlineExceeded))
	})
	return w
}

func (w *streamWatchdog) Context() context.Context {
	if w == nil {
		return context.Background()
	}
	return w.ctx
}

// Touch marks active stream progress (model body/event data) and resets the
// idle watchdog timer. Response headers are not progress: callers must not
// Touch on headers, or a gateway that flushes headers early would switch the
// first-byte budget to the shorter idle budget.
func (w *streamWatchdog) Touch() {
	if w == nil {
		return
	}
	w.firstByte.Store(true)
	w.mu.Lock()
	if !w.stopped && w.idleTimer != nil {
		w.idleTimer.Reset(w.idleDur)
	}
	w.mu.Unlock()
}

// Stop releases both watchdog timers and cancels the derived context.
func (w *streamWatchdog) Stop() {
	if w == nil {
		return
	}
	w.mu.Lock()
	if !w.stopped {
		w.stopped = true
		if w.idleTimer != nil {
			w.idleTimer.Stop()
		}
		if w.maxTimer != nil {
			w.maxTimer.Stop()
		}
	}
	w.mu.Unlock()
	w.cancel(nil)
}

// Err enriches an I/O or context error with the watchdog's diagnostic cause
// when the watchdog (rather than the parent context) fired.
func (w *streamWatchdog) Err(err error) error {
	if err == nil || w == nil {
		return err
	}
	if cause := context.Cause(w.ctx); cause != nil && cause != w.ctx.Err() {
		return cause
	}
	return err
}

// WrapReader wraps a streaming HTTP response body so every non-empty Read
// resets the idle timeout.
func (w *streamWatchdog) WrapReader(r io.Reader) io.Reader {
	if w == nil || r == nil {
		return r
	}
	return &watchdogReader{r: r, w: w}
}

type watchdogReader struct {
	r io.Reader
	w *streamWatchdog
}

func (wr *watchdogReader) Read(p []byte) (int, error) {
	n, err := wr.r.Read(p)
	if n > 0 {
		wr.w.Touch()
	}
	return n, err
}

type streamWatchdogKey struct{}

func withStreamWatchdog(ctx context.Context, w *streamWatchdog) context.Context {
	return context.WithValue(ctx, streamWatchdogKey{}, w)
}

func streamWatchdogFromContext(ctx context.Context) *streamWatchdog {
	if ctx == nil {
		return nil
	}
	w, _ := ctx.Value(streamWatchdogKey{}).(*streamWatchdog)
	return w
}

func wrapStreamReader(ctx context.Context, r io.Reader) io.Reader {
	if w := streamWatchdogFromContext(ctx); w != nil {
		return w.WrapReader(r)
	}
	return r
}
