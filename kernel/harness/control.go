package harness

import (
	"context"
	"errors"
	"strings"
	"sync"
)

// ErrAborted is attached as the cancellation cause when ControlQueue.Abort stops
// an active harness or session turn.
var ErrAborted = errors.New("session aborted")

// DeliveryMode selects whether queued steering or follow-up inputs are drained
// one message per checkpoint or concatenated/batched all at once.
type DeliveryMode string

const (
	DeliveryOneAtATime DeliveryMode = "one-at-a-time"
	DeliveryAll        DeliveryMode = "all"
)

const maxQueuedControlItems = 64

// ControlSnapshot reports the live control-queue state without exposing internal slices.
type ControlSnapshot struct {
	Running         bool     `json:"running"`
	PendingSteer    []string `json:"pending_steer,omitempty"`
	PendingFollowUp []string `json:"pending_follow_up,omitempty"`
	AbortReason     string   `json:"abort_reason,omitempty"`
}

// ControlQueue provides thread-safe mid-run steering, post-turn follow-up
// queueing, and cancellation for a Runner or session.Session.
type ControlQueue struct {
	mu           sync.Mutex
	steer        []string
	followUp     []string
	steerMode    DeliveryMode
	followUpMode DeliveryMode
	store        ControlStore
	running      bool
	cancel       context.CancelCauseFunc
	abortPending bool
	abortReason  string
}

// NewControlQueue creates a ControlQueue with default delivery policies
// (steering: all pending corrections at the next safe checkpoint; follow-up:
// one queued user turn at a time after the current turn finishes).
func NewControlQueue() *ControlQueue {
	return &ControlQueue{
		steerMode:    DeliveryAll,
		followUpMode: DeliveryOneAtATime,
	}
}

// WithStore attaches a persistent ControlStore and restores any previously
// saved steer/follow-up items (prepended ahead of any in-memory items).
func (q *ControlQueue) WithStore(store ControlStore) error {
	if q == nil || store == nil {
		return nil
	}
	loadedSteer, loadedFollowUp, err := store.Load()
	q.mu.Lock()
	q.store = store
	if err == nil {
		if len(loadedSteer) > 0 {
			q.steer = append(loadedSteer, q.steer...)
			if len(q.steer) > maxQueuedControlItems {
				q.steer = q.steer[len(q.steer)-maxQueuedControlItems:]
			}
		}
		if len(loadedFollowUp) > 0 {
			q.followUp = append(loadedFollowUp, q.followUp...)
			if len(q.followUp) > maxQueuedControlItems {
				q.followUp = q.followUp[len(q.followUp)-maxQueuedControlItems:]
			}
		}
	}
	steerSnap := append([]string(nil), q.steer...)
	followSnap := append([]string(nil), q.followUp...)
	q.mu.Unlock()
	if err != nil {
		return err
	}
	if len(steerSnap) > 0 || len(followSnap) > 0 {
		_ = store.Save(steerSnap, followSnap)
	}
	return nil
}

func (q *ControlQueue) persistLocked() {
	if q == nil || q.store == nil {
		return
	}
	_ = q.store.Save(append([]string(nil), q.steer...), append([]string(nil), q.followUp...))
}

// SetModes configures delivery modes for steer and follow-up draining.
func (q *ControlQueue) SetModes(steer, followUp DeliveryMode) {
	if q == nil {
		return
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if steer == DeliveryOneAtATime || steer == DeliveryAll {
		q.steerMode = steer
	}
	if followUp == DeliveryOneAtATime || followUp == DeliveryAll {
		q.followUpMode = followUp
	}
}

// Steer enqueues a steering message to be injected at the next tool boundary or
// before the next model turn. Returns the updated steer queue length.
func (q *ControlQueue) Steer(text string) int {
	if q == nil {
		return 0
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.steer) >= maxQueuedControlItems {
		copy(q.steer, q.steer[1:])
		q.steer[len(q.steer)-1] = text
	} else {
		q.steer = append(q.steer, text)
	}
	q.persistLocked()
	return len(q.steer)
}

// FollowUp enqueues a follow-up message to execute automatically once the
// current run reaches a normal final answer. Returns the updated queue length.
func (q *ControlQueue) FollowUp(text string) int {
	if q == nil {
		return 0
	}
	text = strings.TrimSpace(text)
	if text == "" {
		return 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.followUp) >= maxQueuedControlItems {
		copy(q.followUp, q.followUp[1:])
		q.followUp[len(q.followUp)-1] = text
	} else {
		q.followUp = append(q.followUp, text)
	}
	q.persistLocked()
	return len(q.followUp)
}

// HasSteer reports whether at least one steering message is waiting.
func (q *ControlQueue) HasSteer() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.steer) > 0
}

// HasFollowUp reports whether at least one follow-up message is waiting.
func (q *ControlQueue) HasFollowUp() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.followUp) > 0
}

// DrainSteer removes and returns pending steering messages according to mode
// (or the queue's configured default when mode is empty).
func (q *ControlQueue) DrainSteer(mode ...DeliveryMode) []string {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.steer) == 0 {
		return nil
	}
	m := q.steerMode
	if len(mode) > 0 && mode[0] != "" {
		m = mode[0]
	}
	out := drainSlice(&q.steer, m)
	if len(out) > 0 {
		q.persistLocked()
	}
	return out
}

// DrainFollowUp removes and returns pending follow-up messages according to mode
// (or the queue's configured default when mode is empty).
func (q *ControlQueue) DrainFollowUp(mode ...DeliveryMode) []string {
	if q == nil {
		return nil
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	if len(q.followUp) == 0 {
		return nil
	}
	m := q.followUpMode
	if len(mode) > 0 && mode[0] != "" {
		m = mode[0]
	}
	out := drainSlice(&q.followUp, m)
	if len(out) > 0 {
		q.persistLocked()
	}
	return out
}

func drainSlice(items *[]string, mode DeliveryMode) []string {
	if len(*items) == 0 {
		return nil
	}
	if mode == DeliveryOneAtATime {
		first := (*items)[0]
		copy(*items, (*items)[1:])
		(*items)[len(*items)-1] = ""
		*items = (*items)[:len(*items)-1]
		return []string{first}
	}
	out := append([]string(nil), (*items)...)
	*items = (*items)[:0]
	return out
}

// Pending returns current (steerCount, followUpCount).
func (q *ControlQueue) Pending() (int, int) {
	if q == nil {
		return 0, 0
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.steer), len(q.followUp)
}

// Snapshot returns a point-in-time copy of running status and queued inputs.
func (q *ControlQueue) Snapshot() ControlSnapshot {
	if q == nil {
		return ControlSnapshot{}
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return ControlSnapshot{
		Running:         q.running,
		PendingSteer:    append([]string(nil), q.steer...),
		PendingFollowUp: append([]string(nil), q.followUp...),
		AbortReason:     q.abortReason,
	}
}

// Clear empties both steer and follow-up queues.
func (q *ControlQueue) Clear() {
	if q == nil {
		return
	}
	q.mu.Lock()
	q.steer = q.steer[:0]
	q.followUp = q.followUp[:0]
	q.persistLocked()
	q.mu.Unlock()
}

// ClearSteer empties only the steer queue.
func (q *ControlQueue) ClearSteer() {
	if q == nil {
		return
	}
	q.mu.Lock()
	q.steer = q.steer[:0]
	q.persistLocked()
	q.mu.Unlock()
}

// ClearFollowUp empties only the follow-up queue.
func (q *ControlQueue) ClearFollowUp() {
	if q == nil {
		return
	}
	q.mu.Lock()
	q.followUp = q.followUp[:0]
	q.persistLocked()
	q.mu.Unlock()
}

// Abort cancels the currently bound run (if any) and returns true if an active
// run was signaled. If called right before a run binds, pass clearQueues to
// drop pending inputs.
func (q *ControlQueue) Abort(reason string) bool {
	if q == nil {
		return false
	}
	reason = strings.TrimSpace(reason)
	q.mu.Lock()
	q.abortReason = reason
	cancel := q.cancel
	running := q.running
	if running && cancel == nil {
		q.abortPending = true
	}
	q.mu.Unlock()
	if cancel != nil {
		cause := error(ErrAborted)
		if reason != "" {
			cause = &abortError{reason: reason}
		}
		cancel(cause)
		return true
	}
	return running
}

// IsRunning reports whether a run is currently attached to this queue.
func (q *ControlQueue) IsRunning() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	return q.running
}

// BindContext attaches a cancellable child context to the queue for one run's
// lifetime and returns (derivedCtx, release). Calling Abort signals derivedCtx.
func (q *ControlQueue) BindContext(parent context.Context) (context.Context, func()) {
	if q == nil {
		return parent, func() {}
	}
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithCancelCause(parent)
	q.mu.Lock()
	prevCancel := q.cancel
	prevRunning := q.running
	q.cancel = cancel
	q.running = true
	pendingAbort := q.abortPending
	reason := q.abortReason
	q.abortPending = false
	if !pendingAbort {
		q.abortReason = ""
	}
	q.mu.Unlock()
	if pendingAbort {
		cause := error(ErrAborted)
		if reason != "" {
			cause = &abortError{reason: reason}
		}
		cancel(cause)
	}
	var once sync.Once
	return ctx, func() {
		once.Do(func() {
			cancel(nil)
			q.mu.Lock()
			q.cancel = prevCancel
			q.running = prevRunning
			q.mu.Unlock()
		})
	}
}

type abortError struct{ reason string }

func (e *abortError) Error() string { return ErrAborted.Error() + ": " + e.reason }
func (e *abortError) Unwrap() error { return ErrAborted }
