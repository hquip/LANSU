package mcp

import (
	"bufio"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

func TestStdioWriteCancelsBlockedPipeAndUnblocksSubsequentCalls(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()

	tr := &stdioTransport{
		stdin:   pw,
		pending: map[int64]chan jsonrpcMessage{},
		done:    make(chan struct{}),
	}
	defer tr.close()

	ctx1, cancel1 := context.WithTimeout(context.Background(), 60*time.Millisecond)
	defer cancel1()

	start := time.Now()
	_, err := tr.call(ctx1, "tools/list", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected DeadlineExceeded on blocked stdin pipe, got %v", err)
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("canceled stdio write took too long: %s", elapsed)
	}

	// Subsequent caller must fail fast rather than blocking forever on writeMu.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel2()
	start2 := time.Now()
	_, err2 := tr.call(ctx2, "tools/list", nil)
	if err2 == nil || !strings.Contains(err2.Error(), "transport closed") {
		t.Fatalf("expected fast transport closed error on follow-up call, got %v", err2)
	}
	if elapsed := time.Since(start2); elapsed > 200*time.Millisecond {
		t.Fatalf("follow-up stdio call stalled: %s", elapsed)
	}
}

func TestStdioQueuedWriteCancelPreservesHealthyTransport(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()

	tr := &stdioTransport{
		stdin:   pw,
		pending: map[int64]chan jsonrpcMessage{},
		done:    make(chan struct{}),
	}
	defer tr.close()

	// Start write 1, which blocks on the unbuffered io.Pipe until we read from pr.
	firstDone := make(chan error, 1)
	go func() {
		firstDone <- tr.notify(context.Background(), "first", nil)
	}()
	// Give writeLoop a brief moment to dequeue write 1 and enter stdin.Write.
	time.Sleep(25 * time.Millisecond)

	// Enqueue write 2 behind write 1 and cancel it before write 1 finishes.
	ctx2, cancel2 := context.WithTimeout(context.Background(), 40*time.Millisecond)
	defer cancel2()
	if err := tr.notify(ctx2, "second", nil); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("expected queued write 2 to return DeadlineExceeded, got %v", err)
	}

	// Now drain write 1 from the pipe; transport must still be healthy and skip write 2.
	reader := bufio.NewReader(pr)
	line1, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read first line failed: %v", err)
	}
	if !strings.Contains(line1, `"method":"first"`) {
		t.Fatalf("unexpected first line: %q", line1)
	}
	if err := <-firstDone; err != nil {
		t.Fatalf("write 1 should succeed after queued write 2 canceled: %v", err)
	}

	// Write 3 must still work on the healthy transport.
	thirdDone := make(chan error, 1)
	go func() {
		thirdDone <- tr.notify(context.Background(), "third", nil)
	}()
	line3, err := reader.ReadString('\n')
	if err != nil {
		t.Fatalf("read third line failed: %v", err)
	}
	if !strings.Contains(line3, `"method":"third"`) {
		t.Fatalf("expected third line (skipping canceled second), got %q", line3)
	}
	if err := <-thirdDone; err != nil {
		t.Fatalf("write 3 failed: %v", err)
	}
}

func TestStdioNotifyHonorsCanceledContext(t *testing.T) {
	pr, pw := io.Pipe()
	defer pr.Close()
	tr := &stdioTransport{
		stdin:   pw,
		pending: map[int64]chan jsonrpcMessage{},
		done:    make(chan struct{}),
	}
	defer tr.close()

	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := tr.notify(ctx, "ping", nil); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}
