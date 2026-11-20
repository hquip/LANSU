package cliapp

import (
	"fmt"
	"io"
	"sync"
	"time"
)

// spinnerVerbs are the rotating status words for the running-status line. They
// echo the reference CLI's playful "working…" verbs but are localized to
// Simplified Chinese per the project's language rule.
var spinnerVerbs = []string{
	"琢磨中", "盘算中", "推敲中", "码字中", "翻找中",
	"消化中", "捣鼓中", "梳理中", "打磨中", "运筹中",
}

const (
	// spinnerInterval is how often the frame is repainted. It is well under a
	// second so the line feels alive while the model thinks, without burning CPU.
	spinnerInterval = 150 * time.Millisecond
	// spinnerClear returns the cursor to the start of the line and erases it, so
	// the next paint (or a permanent output line) starts from a clean column.
	spinnerClear = "\r\x1b[K"
)

// spinnerVerb picks the rotating verb for an elapsed time, advancing once per
// second and wrapping around the list.
func spinnerVerb(elapsed time.Duration) string {
	if elapsed < 0 {
		elapsed = 0
	}
	return spinnerVerbs[int(elapsed.Seconds())%len(spinnerVerbs)]
}

// spinnerFrameText renders one frame: the dimmed process-line bullet, the
// rotating verb, the elapsed time, and the interrupt hint. It reuses
// formatRunDuration so the running clock reads the same way the completion line
// does.
func spinnerFrameText(verb string, elapsed time.Duration, hint string) string {
	return fmt.Sprintf("· %s… (%s · %s)", verb, formatRunDuration(elapsed), hint)
}

// chatSpinner draws a single, in-place "working…" line at the bottom of a run
// so a non-streaming turn is not a silent wait. It only runs on a real
// terminal. Every terminal write it makes is serialized against the step
// emitter through a shared mutex, so a frame never interleaves with a permanent
// output line: the emitter clears the spinner before printing and the spinner
// only repaints on its own tick while it holds the lock.
type chatSpinner struct {
	out  io.Writer
	mu   *sync.Mutex // shared with the step emitter
	hint string

	started time.Time
	active  bool
	shown   bool
	stopCh  chan struct{}
	doneCh  chan struct{}
}

// newChatSpinner builds a spinner writing to out (the status stream), guarded
// by the emitter's mutex.
func newChatSpinner(out io.Writer, mu *sync.Mutex, hint string) *chatSpinner {
	return &chatSpinner{out: out, mu: mu, hint: hint}
}

// start begins repainting the line from the given run-start instant.
func (s *chatSpinner) start(started time.Time) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.started = started
	s.active = true
	// Capture the channels locally and hand them to the loop as arguments so the
	// goroutine never reads s.stopCh/s.doneCh without the mutex. stop() rewrites
	// those fields under the lock; a lock-free read in the select was a data race.
	stopCh := make(chan struct{})
	doneCh := make(chan struct{})
	s.stopCh = stopCh
	s.doneCh = doneCh
	s.mu.Unlock()
	go s.loop(stopCh, doneCh)
}

func (s *chatSpinner) loop(stopCh, doneCh chan struct{}) {
	defer close(doneCh)
	ticker := time.NewTicker(spinnerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			s.mu.Lock()
			if s.active {
				s.paintLocked()
			}
			s.mu.Unlock()
		}
	}
}

// paintLocked draws the current frame in place. The caller holds the mutex.
func (s *chatSpinner) paintLocked() {
	elapsed := time.Since(s.started)
	_, _ = io.WriteString(s.out, spinnerClear+spinnerFrameText(spinnerVerb(elapsed), elapsed, s.hint))
	s.shown = true
}

// clearLocked erases the spinner line if one is currently drawn, so the emitter
// can print a permanent line from a clean column. The caller holds the mutex.
func (s *chatSpinner) clearLocked() {
	if s == nil || !s.shown {
		return
	}
	_, _ = io.WriteString(s.out, spinnerClear)
	s.shown = false
}

// pauseLocked stops further frames without tearing down the goroutine, used
// when the model starts streaming an answer and the spinner would otherwise
// fight the streamed text for the line. The caller holds the mutex.
func (s *chatSpinner) pauseLocked() {
	if s == nil {
		return
	}
	s.clearLocked()
	s.active = false
}

// stop erases the line and shuts the goroutine down. Safe to call once per
// start; a nil or never-started spinner is a no-op.
func (s *chatSpinner) stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	stopCh := s.stopCh
	if stopCh == nil {
		s.mu.Unlock()
		return
	}
	s.clearLocked()
	s.active = false
	s.stopCh = nil
	doneCh := s.doneCh
	s.mu.Unlock()
	close(stopCh)
	<-doneCh
}
