package agent

import (
	"sync"
	"testing"
	"time"

	"lansu/db"
)

func TestActivityDispatcherPrioritizesCriticalRecordsUnderFullQueue(t *testing.T) {
	block := make(chan struct{})
	firstEntered := make(chan struct{}, 1)
	var mu sync.Mutex
	var got []db.Activity
	d := newActivityDispatcher(func(a db.Activity) {
		select {
		case firstEntered <- struct{}{}:
			<-block
		default:
		}
		mu.Lock()
		got = append(got, a)
		mu.Unlock()
	})
	// Block consumer goroutine on the very first item.
	d.send(db.Activity{Kind: "text", Summary: "blocker"})
	<-firstEntered

	// Fill queue past capacity with transient progress + normal text + critical records.
	for i := 0; i < captureEmitQueueSize+20; i++ {
		d.send(db.Activity{Kind: "progress", Summary: "transient"})
	}
	d.send(db.Activity{Kind: "approval_request", Summary: "must-keep-approval"})
	d.send(db.Activity{Kind: "tool_result", Tool: "report_finding", Summary: "must-keep-finding"})
	for i := 0; i < captureEmitQueueSize+20; i++ {
		d.send(db.Activity{Kind: "text", Summary: "normal-text"})
	}
	d.send(db.Activity{Kind: "result", Summary: "must-keep-result"})

	close(block)
	prevTimeout := captureEmitDrainTimeout
	captureEmitDrainTimeout = 2 * time.Second
	defer func() { captureEmitDrainTimeout = prevTimeout }()
	d.closeAndDrain()

	mu.Lock()
	defer mu.Unlock()
	var sawApproval, sawFinding, sawResult bool
	for _, a := range got {
		switch a.Summary {
		case "must-keep-approval":
			sawApproval = true
		case "must-keep-finding":
			sawFinding = true
		case "must-keep-result":
			sawResult = true
		}
	}
	if !sawApproval || !sawFinding || !sawResult {
		t.Fatalf("critical activity dropped under backpressure: approval=%v finding=%v result=%v (total=%d)",
			sawApproval, sawFinding, sawResult, len(got))
	}
}
