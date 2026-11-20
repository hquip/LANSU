package cliapp

import (
	"os"
	"sync"
	"testing"
)

// A regular file is never a console, so on every platform the watcher must
// degrade to a no-op: onEsc never fires and the whole lifecycle is safe to
// drive repeatedly. This also exercises the non-Windows fallback directly.
func TestRunKeyWatchNoopOnNonConsole(t *testing.T) {
	f, err := os.CreateTemp(t.TempDir(), "notty-*")
	if err != nil {
		t.Fatalf("temp file: %v", err)
	}
	defer f.Close()

	var mu sync.Mutex
	fired := 0
	w := startRunKeyWatch(f, func() {
		mu.Lock()
		fired++
		mu.Unlock()
	})
	if w == nil {
		t.Fatal("startRunKeyWatch returned nil")
	}
	if w.supported() {
		t.Fatal("a regular file must not be reported as a console")
	}

	// suspend/resume and stop/close must all be safe no-ops, and repeatable.
	resume := w.suspend()
	resume()
	w.stop()
	w.stop()
	w.close()
	w.close()

	mu.Lock()
	got := fired
	mu.Unlock()
	if got != 0 {
		t.Fatalf("onEsc fired %d times on a non-console watcher", got)
	}
}

// Nil inputs must not panic and must yield an unsupported watcher whose
// lifecycle methods are inert.
func TestRunKeyWatchNilInputs(t *testing.T) {
	w := startRunKeyWatch(nil, nil)
	if w == nil {
		t.Fatal("startRunKeyWatch(nil, nil) returned nil")
	}
	if w.supported() {
		t.Fatal("nil input must be unsupported")
	}
	w.suspend()() // suspend then immediately resume
	w.stop()
	w.close()

	var nilWatcher *runKeyWatcher
	if nilWatcher.supported() {
		t.Fatal("nil *runKeyWatcher must report unsupported")
	}
}
