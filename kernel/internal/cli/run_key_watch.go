package cliapp

import (
	"errors"
	"os"
	"sync"
)

// runKeyPollIntervalMs bounds how long the watcher blocks on one console poll
// before it re-checks its stop channel. It is small enough that stop()/suspend()
// return promptly (a run ending or an approval prompt opening) yet large enough
// that an idle run does not spin the CPU.
const runKeyPollIntervalMs = 50

// errRunKeyWatchUnsupported marks a platform or stream that cannot deliver
// discrete key events, so startRunKeyWatch degrades to a no-op watcher and
// Ctrl+C (SIGINT) stays the sole interrupt.
var errRunKeyWatchUnsupported = errors.New("run key watch unsupported")

// runKeyWatcher watches the terminal for a standalone Esc keypress while a turn
// is running and calls onEsc when it sees one, so the operator can abort a
// model/tool run the way the reference CLI does. Ctrl+C keeps working through
// the existing SIGINT path untouched; this only ADDS Esc, which a cooked-mode
// terminal cannot deliver as a signal.
//
// The watcher reads raw console key events on its own goroutine, so it must
// never run at the same time as the line editor or the approval prompt, both of
// which read stdin themselves. Callers start it for the duration of a run and
// suspend it around any prompt that consumes input.
type runKeyWatcher struct {
	onEsc func()

	mu      sync.Mutex
	reader  *consoleKeyReader // nil when the platform/stream is unsupported
	stopCh  chan struct{}
	doneCh  chan struct{}
	running bool
}

// startRunKeyWatch begins watching inFile for Esc and returns a watcher. When
// the platform cannot read discrete key events (non-Windows today) or inFile is
// not a real console, it returns a no-op watcher: Ctrl+C remains the only
// interrupt and nothing about the existing signal path changes.
func startRunKeyWatch(inFile *os.File, onEsc func()) *runKeyWatcher {
	w := &runKeyWatcher{onEsc: onEsc}
	if inFile == nil || onEsc == nil {
		return w
	}
	reader, err := newConsoleKeyReader(inFile.Fd())
	if err != nil || reader == nil {
		return w // unsupported: no-op watcher
	}
	w.reader = reader
	w.begin()
	return w
}

// supported reports whether this watcher actually reads key events. It is false
// for the no-op watcher, letting callers tailor hints ("Esc" vs "Ctrl+C").
func (w *runKeyWatcher) supported() bool {
	if w == nil {
		return false
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.reader != nil
}

// begin launches the polling goroutine. It is a no-op when unsupported or
// already running, so suspend/resume can restart cleanly.
func (w *runKeyWatcher) begin() {
	w.mu.Lock()
	if w.reader == nil || w.running {
		w.mu.Unlock()
		return
	}
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	w.stopCh = stopCh
	w.doneCh = doneCh
	w.running = true
	w.mu.Unlock()
	go w.loop(stopCh, doneCh)
}

// loop polls for key events until stopped. stopCh/doneCh are passed by value so
// the goroutine never reads w.stopCh/w.doneCh without the mutex.
func (w *runKeyWatcher) loop(stopCh, doneCh chan struct{}) {
	defer close(doneCh)
	for {
		select {
		case <-stopCh:
			return
		default:
		}
		esc, err := w.reader.poll(runKeyPollIntervalMs)
		if err != nil {
			// The console became unreadable; drop to Ctrl+C only rather than
			// spinning on a permanent error.
			return
		}
		if !esc {
			continue
		}
		// Re-check stop so a keystroke that lands exactly as the caller tears
		// the watcher down (for an approval prompt or run end) does not fire a
		// stale interrupt against the next operation.
		select {
		case <-stopCh:
			return
		default:
		}
		if w.onEsc != nil {
			w.onEsc()
		}
	}
}

// stop halts polling and joins the goroutine. It leaves the console reader in
// place (mode unchanged) so suspend can restart it. Safe to call repeatedly.
func (w *runKeyWatcher) stop() {
	w.mu.Lock()
	if !w.running {
		w.mu.Unlock()
		return
	}
	stopCh := w.stopCh
	doneCh := w.doneCh
	w.running = false
	w.stopCh = nil
	w.doneCh = nil
	w.mu.Unlock()
	close(stopCh)
	<-doneCh
}

// suspend pauses the watcher so an approval prompt can own stdin, returning a
// resume function that restarts it. It fully stops the goroutine — never merely
// flags it — so the watcher cannot consume the prompt's keystrokes. A no-op
// watcher yields a no-op resume.
func (w *runKeyWatcher) suspend() (resume func()) {
	if !w.supported() {
		return func() {}
	}
	w.stop()
	return func() { w.begin() }
}

// close permanently tears the watcher down: it stops polling and restores the
// original console mode. Called when the operation finishes.
func (w *runKeyWatcher) close() {
	w.stop()
	w.mu.Lock()
	reader := w.reader
	w.reader = nil
	w.mu.Unlock()
	if reader != nil {
		_ = reader.close()
	}
}
