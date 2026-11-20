package llm

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"sync/atomic"
)

// HTTPFailure carries a status without depending on server-controlled text.
type HTTPFailure struct {
	Status int
	Detail string
}

// ErrEmptyModelResponse marks a fully decoded response with no assistant
// output. Hosts may retry this bounded case without replaying partial output.
var ErrEmptyModelResponse = errors.New("llm response choices empty")

func (e *HTTPFailure) Error() string { return fmt.Sprintf("model HTTP %d: %s", e.Status, e.Detail) }

type responseObservationKey struct{}
type responseObservation struct {
	started atomic.Bool
	notify  func()
}

// WithResponseObservation observes successful HTTP headers. This deliberately
// conservative boundary covers hidden tool deltas and interrupted response bodies.
func WithResponseObservation(ctx context.Context, notify func()) context.Context {
	return context.WithValue(ctx, responseObservationKey{}, &responseObservation{notify: notify})
}
func markResponseStarted(ctx context.Context) {
	if observation, ok := ctx.Value(responseObservationKey{}).(*responseObservation); ok && !observation.started.Swap(true) && observation.notify != nil {
		observation.notify()
	}
}
func responseStarted(ctx context.Context) bool {
	observation, _ := ctx.Value(responseObservationKey{}).(*responseObservation)
	return observation != nil && observation.started.Load()
}

// FailoverableFailure excludes cancellation, validation, and model-output errors.
func FailoverableFailure(err error) bool {
	if err == nil || errors.Is(err, context.Canceled) {
		return false
	}
	// The host checks its outer context separately. A provider's shorter request
	// deadline can fail over while the overall host request still has budget.
	if errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	var status *HTTPFailure
	if errors.As(err, &status) {
		return status.Status == 401 || status.Status == 429 || status.Status >= 500 && status.Status <= 599
	}
	var network net.Error
	return errors.As(err, &network) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
}

type finalModelFailure struct{ cause error }

func (e *finalModelFailure) Error() string { return e.cause.Error() }
func (e *finalModelFailure) Unwrap() error { return e.cause }

// FinalModelFailure prevents the outer agent loop from replaying a request after
// a host route decision or hidden partial response.
func FinalModelFailure(err error) error {
	if err == nil {
		return nil
	}
	return &finalModelFailure{cause: err}
}
func IsFinalModelFailure(err error) bool { var final *finalModelFailure; return errors.As(err, &final) }
