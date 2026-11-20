package review

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCaptureSnapshotContextCanceledBeforeFilesystemAccess(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	missing := filepath.Join(t.TempDir(), "missing")
	if _, err := CaptureSnapshotContext(ctx, missing); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected cancellation before reading directory, got %v", err)
	}
	if _, err := Collect(ctx, CollectOptions{Root: t.TempDir(), NoExternalProcesses: true}); !errors.Is(err, context.Canceled) {
		t.Fatalf("collector continued after canceled snapshot: %v", err)
	}
}

// A controlled cancellation point avoids a timing-dependent race with fast
// temporary disks. Canceling the real underlying context preserves its Done
// channel and lets the walk observe cancellation after it has started.
type snapshotCancelContext struct {
	context.Context
	cancel context.CancelFunc
	checks int
}

func (c *snapshotCancelContext) Err() error {
	c.checks++
	if c.checks == 12 {
		c.cancel()
	}
	return c.Context.Err()
}

func TestCaptureSnapshotContextCanceledDuringTraversal(t *testing.T) {
	root := t.TempDir()
	for i := 0; i < 50; i++ {
		if err := os.WriteFile(filepath.Join(root, strconv.Itoa(i)+".txt"), []byte("source"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base, cancel := context.WithCancel(context.Background())
	defer cancel()
	ctx := &snapshotCancelContext{Context: base, cancel: cancel}
	snapshot, err := CaptureSnapshotContext(ctx, root)
	if !errors.Is(err, context.Canceled) || snapshot != nil {
		t.Fatalf("canceled walk returned completed/partial baseline: snapshot=%v err=%v", snapshot, err)
	}
}

type cancelOnFirstRead struct {
	reader io.Reader
	cancel context.CancelFunc
}

func (r cancelOnFirstRead) Read(p []byte) (int, error) {
	n, err := r.reader.Read(p)
	r.cancel()
	return n, err
}

func TestSnapshotContextReaderStopsHashingAfterCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	reader := snapshotContextReader{ctx: ctx, reader: cancelOnFirstRead{reader: strings.NewReader(strings.Repeat("a", 100000)), cancel: cancel}}
	n, err := io.Copy(io.Discard, reader)
	if !errors.Is(err, context.Canceled) || n >= 100000 {
		t.Fatalf("hash reader consumed whole file after cancellation: bytes=%d err=%v", n, err)
	}
}
