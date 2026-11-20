package cliapp

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

const (
	// footerMarker is the running-turn glyph, matching the reference CLI's
	// magenta star that sits above the input box while a turn works.
	footerMarker = "\x1b[35m✳\x1b[0m "
	// Synchronized-update markers: terminals that understand them commit a repaint
	// atomically (no flicker); every other terminal ignores an unknown private
	// mode, so these are safe to emit unconditionally.
	footerSyncBegin = "\x1b[?2026h"
	footerSyncEnd   = "\x1b[?2026l"
)

// chatFooter keeps a running-turn status region pinned just below the scrolling
// output: a rotating "working…" status line, the (idle) rounded input frame, and
// the dimmed status bar — the same furniture the input prompt shows, so a working
// turn looks like the reference CLI instead of collapsing to a silent line.
//
// Rendering is deliberately low-tech: no scroll region and no cursor save/restore
// (DECSTBM / DECSC / DECRC are unreliable on Windows ConPTY and were the cause of
// the footer wrecking the screen there). Instead it uses only the relative-cursor
// primitives already proven by the input renderer and the spinner: erase-line
// (\x1b[2K), CR/LF, and relative cursor-up (\x1b[nA). The footer is always redrawn
// at the current cursor — the tail of the output — and every paint leaves the
// cursor back at the footer's top row, giving output and the next repaint a stable
// insertion point. Because everything is relative to the current cursor, terminal
// scrolling is handled by the terminal itself; the math never depends on absolute
// rows. On teardown the cursor is left exactly where the next ReadLine expects it,
// so the input box reappears seamlessly.
//
// One consequence of having no scroll region: the footer cannot sit below a
// streaming answer line that is still growing (it would fight for the line). So
// while the model streams its answer the footer retracts and tokens append
// inline; it comes back for every non-streaming step (thinking, tool calls,
// process lines), which is where it spends most of a turn.
//
// Every terminal write is serialized against the step emitter through the shared
// mutex so a repaint never splits a permanent line. Off a real terminal, or in a
// window too narrow for the frame, start() is a no-op and enabled() reports false
// so the caller falls back to the single-line spinner.
type chatFooter struct {
	out    io.Writer
	mu     *sync.Mutex
	reader *interactiveChatReader
	hint   string

	started      time.Time
	active       bool
	streaming    bool // true while a streamed answer is flowing; footer stays retracted
	width        int
	renderedRows int // footer rows currently on screen (0 when retracted)
	stopCh       chan struct{}
	doneCh       chan struct{}
}

func newChatFooter(out io.Writer, mu *sync.Mutex, reader *interactiveChatReader, hint string) *chatFooter {
	return &chatFooter{out: out, mu: mu, reader: reader, hint: hint}
}

// start paints the initial footer at the current cursor and begins refreshing the
// status line. It is a no-op when the reader is unavailable or the window is too
// narrow, in which case enabled() stays false.
func (f *chatFooter) start(started time.Time) {
	if f == nil || f.reader == nil || !f.reader.available() {
		return
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.active {
		return
	}
	w, _, err := f.reader.ops.getSize(int(f.reader.outFile.Fd()))
	if err != nil || w < interactiveFrameMinWidth {
		return
	}
	f.width = w
	f.started = started
	f.active = true
	f.streaming = false
	f.paintLocked()
	f.stopCh = make(chan struct{})
	f.doneCh = make(chan struct{})
	go f.loop(f.stopCh, f.doneCh)
}

func (f *chatFooter) loop(stopCh, doneCh chan struct{}) {
	defer close(doneCh)
	ticker := time.NewTicker(spinnerInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stopCh:
			return
		case <-ticker.C:
			f.mu.Lock()
			// Refresh the rotating verb only when the footer is actually shown; a
			// retracted footer (mid-stream) must not be redrawn under the answer.
			if f.active && !f.streaming {
				f.paintLocked()
			}
			f.mu.Unlock()
		}
	}
}

// composeRows builds the footer: the rotating status line, then the idle input
// frame and status bar (reused from the input renderer so they match exactly).
func (f *chatFooter) composeRows() []string {
	elapsed := time.Since(f.started)
	status := footerMarker + fmt.Sprintf("%s… (%s · %s)", spinnerVerb(elapsed), formatRunDuration(elapsed), f.hint)
	rows := []string{status}
	inputRows, _, _ := f.reader.composeInputView(nil, 0, nil, 0, f.width)
	return append(rows, inputRows...)
}

// clearRegionLocked erases the footer rows currently on screen. It assumes the
// cursor sits at the footer's top row (which paintLocked guarantees) and leaves
// it there at column 0 — the insertion point for output or a repaint.
func (f *chatFooter) clearRegionLocked(b *strings.Builder) {
	if f.renderedRows == 0 {
		b.WriteByte('\r')
		return
	}
	for i := 0; i < f.renderedRows; i++ {
		b.WriteString("\x1b[2K")
		if i < f.renderedRows-1 {
			b.WriteString("\r\n")
		}
	}
	if f.renderedRows > 1 {
		fmt.Fprintf(b, "\x1b[%dA", f.renderedRows-1)
	}
	b.WriteByte('\r')
	f.renderedRows = 0
}

// paintLocked erases the previous footer and redraws it at the current cursor,
// leaving the cursor back at the footer's top row so the next output/clear has a
// stable insertion point. Wrapped in a synchronized update so capable terminals
// commit it without flicker.
func (f *chatFooter) paintLocked() {
	if !f.active {
		return
	}
	rows := f.composeRows()
	var b strings.Builder
	b.WriteString(footerSyncBegin)
	f.clearRegionLocked(&b)
	for i, row := range rows {
		if i > 0 {
			b.WriteString("\r\n")
		}
		b.WriteString("\x1b[2K")
		b.WriteString(row)
	}
	// The cursor is on the last row; move it back up to the top row, column 0.
	if n := len(rows) - 1; n > 0 {
		fmt.Fprintf(&b, "\x1b[%dA", n)
	}
	b.WriteByte('\r')
	b.WriteString(footerSyncEnd)
	_, _ = io.WriteString(f.out, b.String())
	f.renderedRows = len(rows)
}

// clearForOutputLocked erases the footer so the emitter can print above it. The
// caller holds the mutex, prints its line(s), then either repaints the footer
// (non-streaming) or leaves it retracted (streaming).
func (f *chatFooter) clearForOutputLocked() {
	if !f.active || f.renderedRows == 0 {
		return
	}
	var b strings.Builder
	b.WriteString(footerSyncBegin)
	f.clearRegionLocked(&b)
	b.WriteString(footerSyncEnd)
	_, _ = io.WriteString(f.out, b.String())
}

// setStreamingLocked marks whether a streamed answer is flowing. While streaming
// the footer stays retracted (no repaint) so tokens append to the answer line
// without the footer stealing it.
func (f *chatFooter) setStreamingLocked(streaming bool) {
	f.streaming = streaming
}

// enabled reports whether the footer actually installed (a real, wide-enough
// terminal). The caller uses it to decide whether to fall back to the spinner.
func (f *chatFooter) enabled() bool {
	if f == nil {
		return false
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.active
}

// stop halts the refresh goroutine and erases the footer, leaving the cursor at
// the output tail (the footer's former top row) so the next ReadLine paints the
// input box seamlessly from there. Safe to call repeatedly and on a nil footer.
func (f *chatFooter) stop() {
	if f == nil {
		return
	}
	f.mu.Lock()
	if !f.active {
		f.mu.Unlock()
		return
	}
	f.active = false
	stopCh := f.stopCh
	doneCh := f.doneCh
	f.stopCh = nil
	var b strings.Builder
	b.WriteString(footerSyncBegin)
	f.clearRegionLocked(&b)
	b.WriteString(footerSyncEnd)
	_, _ = io.WriteString(f.out, b.String())
	f.mu.Unlock()
	if stopCh != nil {
		close(stopCh)
		<-doneCh
	}
}

// startRunStatus installs the running-turn status UI on the App: the full footer
// on a real terminal, or the single-line spinner as a fallback when the footer
// cannot install. The chosen widget is stored on the App so the step emitter can
// serialize output against it and stopRunStatus can tear it down.
func (a *App) startRunStatus(started time.Time, hint string) {
	if a.interactiveReader != nil && a.interactiveReader.available() {
		footer := newChatFooter(a.Err, &a.spinnerMu, a.interactiveReader, hint)
		footer.start(started)
		if footer.enabled() {
			a.footer = footer
			return
		}
	}
	spinner := newChatSpinner(a.Err, &a.spinnerMu, hint)
	a.spinner = spinner
	spinner.start(started)
}

// stopRunStatus tears down whichever running-status widget is active and clears
// the App fields. Safe to call more than once (explicitly after the run and again
// from the deferred cleanup).
func (a *App) stopRunStatus() {
	if a.footer != nil {
		a.footer.stop()
		a.footer = nil
	}
	if a.spinner != nil {
		a.spinner.stop()
		a.spinner = nil
	}
}
