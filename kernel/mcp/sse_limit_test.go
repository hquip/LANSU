package mcp

import (
	"io"
	"strings"
	"testing"
	"time"
)

func TestSSETransportReadLoopDropsOversizedMultiLineEvent(t *testing.T) {
	pr, pw := io.Pipe()
	tr := &sseTransport{
		body:       pr,
		endpointCh: make(chan struct{}),
		pending:    map[int64]chan jsonrpcMessage{},
		done:       make(chan struct{}),
	}
	go tr.readLoop()

	writeErr := make(chan error, 1)
	go func() {
		line := []byte("data: " + strings.Repeat("x", 64*1024) + "\n")
		// Exceed 32 MiB without sending a blank line event delimiter.
		for i := 0; i < 600; i++ {
			if _, err := pw.Write(line); err != nil {
				writeErr <- err
				return
			}
		}
		_ = pw.Close()
		writeErr <- nil
	}()

	select {
	case <-tr.done:
	case <-time.After(5 * time.Second):
		_ = pw.Close()
		t.Fatal("readLoop did not terminate on oversized SSE event")
	}
	if err := <-writeErr; err == nil {
		t.Fatal("expected pipe write to fail once readLoop closed body on oversized SSE event")
	}
}
