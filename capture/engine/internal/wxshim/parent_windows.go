//go:build windows

package wxshim

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"golang.org/x/sys/windows"
)

// The Windows half of the parent reader. The reasoning behind it - and the measurements that show
// the shim never reads the platform channel - live on ParentReaderNote in parent.go; this file is
// only the code that touches a real handle.

// ParentReader accumulates bytes from the server end of the host's platform channel and hands out
// one frame at a time.
//
// A single read is not a single frame. The channel can coalesce two frames into one read and can
// also split one frame across two reads, and both happen on a live peer: the browser writes a
// 5184-byte report, then a 128-byte one, then a further frame back to back. Treating a read as a
// frame therefore discards real frames and reports the length mismatch as though the peer had spoken
// a broken protocol. The fix is to trust the declared total in the header and carve the stream out
// of it, which is what this type does.
//
// What the frames mean is a separate question and is not answered here: see BodyNote. A reader that
// also decided "this one is the applet request" would be repeating the mistake the notes describe.
type ParentReader struct {
	buf []byte
}

// NewParentReader returns a reader with a bounded buffer. The bound matters: a peer that announces a
// huge frame must not be able to grow our heap, so a declaration beyond the cap is an error rather
// than an allocation.
func NewParentReader(capacity int) *ParentReader {
	if capacity < mojoFrameHeader*2 {
		capacity = mojoFrameHeader * 2
	}
	return &ParentReader{buf: make([]byte, 0, capacity)}
}

// Buffered reports how many bytes are held but not yet delivered as a frame.
func (r *ParentReader) Buffered() int { return len(r.buf) }

// NextFrame reads until one complete frame is available and returns it.
//
// The read is issued as an overlapped operation because the handle it is given usually is one: the
// host creates the platform channel with FILE_FLAG_OVERLAPPED, and a duplicated handle keeps that
// property. On such a handle a synchronous ReadFile does not block - it returns success with zero
// bytes transferred - which is indistinguishable from a closed channel unless the zeros are
// rejected here. Waiting on the completion is what makes a quiet channel look quiet instead of
// finished.
//
// A zero-length read on a handle that is genuinely synchronous still means the peer closed the
// channel, so that case is reported as ErrChannelClosed.
func (r *ParentReader) NextFrame(server windows.Handle, capacity int) (ParentFrame, error) {
	if server == 0 || server == windows.InvalidHandle {
		return ParentFrame{}, ErrNoParentChannel
	}
	if capacity < mojoFrameHeader {
		capacity = mojoFrameHeader * 2
	}
	chunk := make([]byte, capacity)
	for {
		if total, ok := frameTotal(r.buf); ok {
			if total <= len(r.buf) {
				raw := make([]byte, total)
				copy(raw, r.buf[:total])
				r.buf = append(r.buf[:0], r.buf[total:]...)
				return ParseParentFrame(raw, time.Now())
			}
			if total > capacity*16 {
				return ParentFrame{}, fmt.Errorf(
					"wxshim: peer declared a %d-byte frame, beyond the %d-byte ceiling",
					total, capacity*16)
			}
		}
		n, err := readPipeChunk(server, chunk)
		if err != nil {
			return ParentFrame{}, err
		}
		if n == 0 {
			return ParentFrame{}, ErrChannelClosed
		}
		r.buf = append(r.buf, chunk[:n]...)
	}
}

// readPipeChunk performs one read, waiting for completion when the handle is overlapped.
//
// The overlapped form is attempted first and a handle that refuses it (ERROR_INVALID_PARAMETER, which
// is what a synchronous pipe answers) falls back to the plain call. Doing it in that order means the
// caller never has to know which kind of handle it holds.
func readPipeChunk(server windows.Handle, chunk []byte) (uint32, error) {
	var n uint32
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err == nil {
		defer windows.CloseHandle(event)
		ov := windows.Overlapped{HEvent: event}
		readErr := windows.ReadFile(server, chunk, &n, &ov)
		switch {
		case readErr == nil:
			return n, nil
		case errors.Is(readErr, windows.ERROR_IO_PENDING):
			var done uint32
			if waitErr := windows.GetOverlappedResult(server, &ov, &done, true); waitErr != nil {
				return 0, waitErr
			}
			return done, nil
		case errors.Is(readErr, windows.ERROR_INVALID_PARAMETER):
			// Not an overlapped handle; fall through to the synchronous call below.
		default:
			return 0, readErr
		}
	}
	if err := windows.ReadFile(server, chunk, &n, nil); err != nil {
		return 0, err
	}
	return n, nil
}

// frameTotal reports the total the header declares, if enough bytes are present to read it.
func frameTotal(buf []byte) (int, bool) {
	if len(buf) < 8 {
		return 0, false
	}
	hdr := int(uint32(buf[0]) | uint32(buf[1])<<8 | uint32(buf[2])<<16 | uint32(buf[3])<<24)
	total := int(uint32(buf[4]) | uint32(buf[5])<<8 | uint32(buf[6])<<16 | uint32(buf[7])<<24)
	if hdr < 8 || total < hdr {
		return 0, false
	}
	return total, true
}

// ReadParentFrame reads exactly one frame from the channel with a fresh reader.
//
// Convenience for callers that poll one frame at a time and keep no state. A pump should hold a
// ParentReader instead: this drops any bytes that arrived after the frame it returns.
func ReadParentFrame(server windows.Handle, buf []byte) (ParentFrame, error) {
	if server == 0 || server == windows.InvalidHandle {
		return ParentFrame{}, ErrNoParentChannel
	}
	if len(buf) < mojoFrameHeader {
		return ParentFrame{}, fmt.Errorf("wxshim: frame buffer is %d bytes, need at least %d",
			len(buf), mojoFrameHeader)
	}
	r := NewParentReader(len(buf))
	return r.NextFrame(server, len(buf))
}

// ParentPump reads frames until stop is closed, calling handle for each.
//
// The loop is deliberately synchronous and single-threaded. The browser's own reader is a completion
// port with an overlapped read re-armed on every completion - its ChannelWin keeps the pending read
// at +0xb8 with a 112-byte target at +0xf0 - and copying that structure is a separate piece of work
// from proving the parent side can consume anything at all.
//
// A peer that closes the channel returns nil rather than an error: the pump's contract is "deliver
// until there is nothing more to deliver", and a closed channel is the ordinary end of that, not a
// failure. Callers that need to tell the two apart use ParentReader directly.
func ParentPump(server windows.Handle, stop <-chan struct{}, handle func(ParentFrame)) error {
	reader := NewParentReader(0x20000)
	for {
		select {
		case <-stop:
			return nil
		default:
		}
		frame, err := reader.NextFrame(server, 0x20000)
		if err != nil {
			if IsClosedChannel(err) {
				return nil
			}
			return err
		}
		if handle != nil {
			handle(frame)
		}
	}
}

// IsClosedChannel reports whether err is the end of the channel rather than a fault.
//
// Callers that poll a channel use it to separate "the peer has not started yet" from a real error:
// the retry is legitimate, but swallowing ERROR_ACCESS_DENIED alongside it is not.
func IsClosedChannel(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, ErrChannelClosed) || errors.Is(err, windows.ERROR_BROKEN_PIPE) ||
		errors.Is(err, windows.ERROR_PIPE_NOT_CONNECTED) {
		return true
	}
	return strings.Contains(err.Error(), ErrChannelClosed.Error())
}

// WriteParentFrame sends one frame from the parent back to the browser.
//
// This is the other direction of ParentReader and the reason it exists: a parent that only reads is
// not a peer. The channel's opening exchange needs an answer, and without one the browser holds its
// pending read open forever on a request nobody acknowledges - which is exactly what a 112-byte frame
// sitting at ReadDataAvailable=112 for the browser's whole lifetime looks like.
//
// The two length fields are checked before the write for the same reason they are checked on the way
// in: a frame whose header disagrees with its size is dropped by the receiver without an error, so a
// truncated answer is indistinguishable from a refused one.
func WriteParentFrame(server windows.Handle, raw []byte) error {
	if server == 0 || server == windows.InvalidHandle {
		return ErrNoParentChannel
	}
	if len(raw) < mojoFrameHeader {
		return fmt.Errorf("wxshim: frame is %d bytes, need at least %d", len(raw), mojoFrameHeader)
	}
	if head := uint32(raw[0]) | uint32(raw[1])<<8 | uint32(raw[2])<<16 | uint32(raw[3])<<24; int(head) != mojoFrameHeader {
		return fmt.Errorf("wxshim: frame header size is %d, want %d", head, mojoFrameHeader)
	}
	if total := uint32(raw[4]) | uint32(raw[5])<<8 | uint32(raw[6])<<16 | uint32(raw[7])<<24; int(total) != len(raw) {
		return fmt.Errorf("wxshim: frame declares %d bytes but carries %d", total, len(raw))
	}
	var n uint32
	if err := windows.WriteFile(server, raw, &n, nil); err != nil {
		return err
	}
	if int(n) != len(raw) {
		return fmt.Errorf("wxshim: wrote %d of %d bytes", n, len(raw))
	}
	return nil
}
