package cliapp

import (
	"bytes"
	"strings"
	"sync"
	"testing"
	"time"
)

// The footer's on-screen result needs a real console, but the test reader is a
// complete fake terminal (tty=true, getSize=80x24), so start() actually installs
// the footer and writes its escape sequences into the buffer we hand it. That
// lets us lock down the render contract without a live TTY: it uses only the
// relative-cursor primitives (never DECSTBM scroll regions or DECSC/DECRC cursor
// save/restore, which broke on Windows ConPTY), it retracts while streaming, and
// stop() leaves nothing behind.

func TestChatFooterNoopWithoutReader(t *testing.T) {
	var mu sync.Mutex
	var out bytes.Buffer
	f := newChatFooter(&out, &mu, nil, "Esc 或 Ctrl+C 中断")

	f.start(time.Now())
	if f.enabled() {
		t.Fatal("footer must not enable without a terminal reader")
	}
	f.stop()
	f.start(time.Now())
	f.stop()
	if out.Len() != 0 {
		t.Fatalf("footer wrote escape sequences off-terminal: %q", out.String())
	}
}

func TestChatFooterNilSafe(t *testing.T) {
	var f *chatFooter
	if f.enabled() {
		t.Fatal("nil footer must not report enabled")
	}
	f.stop() // must not panic
}

func TestChatFooterRendersWithRelativePrimitivesOnly(t *testing.T) {
	reader, _, calls := newTestInteractiveChatReader(t, "", 80)
	var mu sync.Mutex
	var out bytes.Buffer
	f := newChatFooter(&out, &mu, reader, "Esc 或 Ctrl+C 中断")

	f.start(time.Now())
	if !f.enabled() {
		t.Fatal("footer should install on the fake terminal (getSize=80x24)")
	}
	if f.renderedRows < 4 {
		t.Fatalf("unexpected renderedRows=%d (want status line + input frame)", f.renderedRows)
	}
	f.stop()
	if f.enabled() {
		t.Fatal("footer still enabled after stop")
	}
	if f.renderedRows != 0 {
		t.Fatalf("footer left %d rows on screen after stop", f.renderedRows)
	}
	got := out.String()

	// Uses only the proven relative-cursor primitives.
	if !strings.Contains(got, "\x1b[2K") {
		t.Fatalf("expected erase-line primitive: %q", got)
	}
	if !strings.Contains(got, footerMarker) {
		t.Fatalf("status marker missing from footer: %q", got)
	}
	if !strings.Contains(got, "╭") || !strings.Contains(got, "╰") {
		t.Fatalf("input frame not painted into footer: %q", got)
	}
	// Must NOT use the ConPTY-hostile sequences that caused the original breakage.
	if strings.Contains(got, "\x1b7") || strings.Contains(got, "\x1b8") {
		t.Fatalf("footer must not use DECSC/DECRC cursor save/restore: %q", got)
	}
	if strings.Contains(got, "\x1b[1;") && strings.Contains(got, "r") {
		// crude check for a DECSTBM "\x1b[1;<n>r"
		if idx := strings.Index(got, "\x1b[1;"); idx >= 0 {
			rest := got[idx+4:]
			if end := strings.IndexByte(rest, 'r'); end >= 0 && end < 6 {
				t.Fatalf("footer must not install a DECSTBM scroll region: %q", got)
			}
		}
	}
	// The footer only renders output; it never flips the terminal into raw mode.
	if calls.makeRaw != 0 || calls.restore != 0 {
		t.Fatalf("footer must not touch raw mode: makeRaw=%d restore=%d", calls.makeRaw, calls.restore)
	}
}

func TestChatFooterRetractsWhileStreaming(t *testing.T) {
	reader, _, _ := newTestInteractiveChatReader(t, "", 80)
	var mu sync.Mutex
	var out bytes.Buffer
	f := newChatFooter(&out, &mu, reader, "Ctrl+C 中断")

	f.start(time.Now())
	if f.renderedRows == 0 {
		t.Fatal("footer should be painted after start")
	}

	// Emitter path for a streamed token: clear the footer, mark streaming; it must
	// stay retracted and a status tick must not repaint it under the answer.
	f.mu.Lock()
	f.clearForOutputLocked()
	f.setStreamingLocked(true)
	retracted := f.renderedRows
	// Simulate the ticker's guarded repaint.
	if f.active && !f.streaming {
		f.paintLocked()
	}
	afterTick := f.renderedRows
	f.mu.Unlock()

	if retracted != 0 {
		t.Fatalf("footer must retract when cleared for output, rows=%d", retracted)
	}
	if afterTick != 0 {
		t.Fatalf("footer must stay retracted while streaming, rows=%d", afterTick)
	}

	// Non-streaming step repaints it.
	f.mu.Lock()
	f.setStreamingLocked(false)
	f.paintLocked()
	restored := f.renderedRows
	f.mu.Unlock()
	if restored == 0 {
		t.Fatal("footer must repaint after streaming ends")
	}

	f.stop()
}
