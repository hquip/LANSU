package agentcore

import (
	"sync"
	"testing"
)

func TestEventHubUnsubscribeIsIdempotent(t *testing.T) {
	h := newEventHub()
	ch, unsubscribe := h.subscribe("thread-1")
	if ch == nil {
		t.Fatal("subscribe returned nil channel")
	}
	unsubscribe()
	// Cleanup paths commonly use both an explicit close and defer. Calling the
	// returned function twice must not panic or close the channel twice.
	unsubscribe()
	select {
	case _, ok := <-ch:
		if ok {
			t.Fatal("unsubscribed channel should be closed")
		}
	default:
		t.Fatal("unsubscribed channel was not closed")
	}
}

func TestEventHubPublishAndUnsubscribeConcurrent(t *testing.T) {
	h := newEventHub()
	_, unsubscribe := h.subscribe("thread-1")
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			for j := 0; j < 2000; j++ {
				h.publish(Event{ThreadID: "thread-1", Type: EventModelThought, Text: "delta"})
			}
		}()
	}
	close(start)
	// publish holds the hub lock while sending, so unsubscribe cannot close a
	// channel copied by an in-flight publisher.
	unsubscribe()
	wg.Wait()
}
