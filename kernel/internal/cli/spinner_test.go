package cliapp

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestSpinnerVerbRotatesEachSecond(t *testing.T) {
	if got := spinnerVerb(-time.Second); got != spinnerVerbs[0] {
		t.Fatalf("negative elapsed should use the first verb, got %q", got)
	}
	if got := spinnerVerb(0); got != spinnerVerbs[0] {
		t.Fatalf("zero elapsed verb = %q, want %q", got, spinnerVerbs[0])
	}
	if got := spinnerVerb(3 * time.Second); got != spinnerVerbs[3] {
		t.Fatalf("3s verb = %q, want %q", got, spinnerVerbs[3])
	}
	// Wraps around the list rather than indexing out of range.
	wrap := time.Duration(len(spinnerVerbs)) * time.Second
	if got := spinnerVerb(wrap); got != spinnerVerbs[0] {
		t.Fatalf("verb did not wrap: %q", got)
	}
}

func TestSpinnerFrameText(t *testing.T) {
	got := spinnerFrameText("琢磨中", 3*time.Second, "Ctrl+C 中断")
	if got != "· 琢磨中… (3s · Ctrl+C 中断)" {
		t.Fatalf("frame text = %q", got)
	}
	// Sub-second turns read in milliseconds, matching the completion line.
	if got := spinnerFrameText("盘算中", 250*time.Millisecond, "esc 中断"); got != "· 盘算中… (250ms · esc 中断)" {
		t.Fatalf("sub-second frame text = %q", got)
	}
}

func TestSpinnerPaintClearPauseSequence(t *testing.T) {
	var mu sync.Mutex
	var buf bytes.Buffer
	s := newChatSpinner(&buf, &mu, "Ctrl+C 中断")
	s.started = time.Now().Add(-3 * time.Second)

	mu.Lock()
	s.paintLocked()
	mu.Unlock()
	if !s.shown {
		t.Fatal("paint should mark the line shown")
	}
	if got := buf.String(); !strings.HasPrefix(got, spinnerClear) || !strings.Contains(got, "· ") || !strings.Contains(got, "· Ctrl+C 中断)") {
		t.Fatalf("painted frame wrong: %q", got)
	}

	buf.Reset()
	mu.Lock()
	s.clearLocked()
	mu.Unlock()
	if s.shown || buf.String() != spinnerClear {
		t.Fatalf("clear should erase once and unset shown: shown=%v out=%q", s.shown, buf.String())
	}

	// Clearing again when nothing is shown writes nothing.
	buf.Reset()
	mu.Lock()
	s.clearLocked()
	mu.Unlock()
	if buf.String() != "" {
		t.Fatalf("redundant clear wrote %q", buf.String())
	}

	// Pause erases the current frame and stops further painting.
	mu.Lock()
	s.paintLocked()
	buf.Reset()
	s.pauseLocked()
	active := s.active
	mu.Unlock()
	if active || s.shown || buf.String() != spinnerClear {
		t.Fatalf("pause should clear and deactivate: active=%v shown=%v out=%q", active, s.shown, buf.String())
	}
}

// start/stop must not hang or race, and stop must leave the line erased.
func TestSpinnerStartStopEndsClean(t *testing.T) {
	var mu sync.Mutex
	var buf bytes.Buffer
	s := newChatSpinner(&buf, &mu, "Ctrl+C 中断")
	s.start(time.Now())
	time.Sleep(2 * spinnerInterval) // let at least one frame paint
	s.stop()

	mu.Lock()
	shown := s.shown
	tail := buf.String()
	mu.Unlock()
	if shown {
		t.Fatal("spinner still marked shown after stop")
	}
	if !strings.HasSuffix(tail, spinnerClear) {
		t.Fatalf("stop should end with a clear sequence, output tail = %q", tail)
	}
	// A second stop is a safe no-op.
	s.stop()
}
