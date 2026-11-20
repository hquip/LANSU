package session

import (
	"context"
	"iter"
)

// Query delivers events on the iterator caller's goroutine. Model/tool workers
// wait until each event has been consumed, keeping approval trace ordering exact.
// Consumer panic, Goexit or early break cancels execution and drains its owner.
func Query(parent context.Context, in QueryInput, deps QueryDeps) iter.Seq2[Event, error] {
	return func(yield func(Event, error) bool) {
		if parent == nil {
			parent = context.Background()
		}
		ctx, cancel := context.WithCancel(parent)
		type item struct {
			event      Event
			err        error
			ack        chan struct{}
			panicValue any
		}
		events := make(chan item)
		gone := make(chan struct{})
		done := make(chan struct{})
		go func() {
			defer close(done)
			defer close(events)
			defer func() {
				if value := recover(); value != nil {
					select {
					case events <- item{panicValue: value}:
					case <-gone:
					}
				}
			}()
			runQuery(ctx, in, deps)(func(event Event, err error) bool {
				next := item{event: event, err: err, ack: make(chan struct{})}
				select {
				case events <- next:
				case <-gone:
					return false
				}
				select {
				case <-next.ack:
					return true
				case <-gone:
					return false
				}
			})
		}()
		defer func() { close(gone); cancel(); <-done }()
		for next := range events {
			if next.panicValue != nil {
				panic(next.panicValue)
			}
			keep := yield(next.event, next.err)
			if !keep {
				cancel()
				return
			}
			close(next.ack)
		}
	}
}
