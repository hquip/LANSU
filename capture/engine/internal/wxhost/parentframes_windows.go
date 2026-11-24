//go:build windows

package wxhost

import (
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
)

// parentReaderCeiling caps how many bytes one frame may declare. Frames observed in a launch run from
// 64 to 4096 bytes; anything far above that is a desynchronised length word, and trusting it would
// mean allocating whatever a corrupt header asks for.
const parentReaderCeiling = 0x200000

// ReadServerFrames reads up to want frames from the server end of a channel and returns them. A
// timeout is not an error: it reports what arrived and lets the caller decide.
//
// The read goes through Overlapped + GetOverlappedResult because the platform channel is opened with
// FILE_FLAG_OVERLAPPED, and a plain ReadFile on such a handle returns success with zero bytes
// transferred. That failure mode is indistinguishable from a closed channel, which is exactly how a
// channel holding a waiting frame was repeatedly read as empty.
func ReadServerFrames(channel NamedChannel, want int, timeout time.Duration) ([]ParentFrame, error) {
	if want <= 0 {
		want = 1
	}
	server, err := DuplicateServer(channel)
	if err != nil {
		return nil, err
	}
	defer windows.CloseHandle(server)

	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return nil, fmt.Errorf("wxhost: create event: %w", err)
	}
	defer windows.CloseHandle(event)

	deadline := time.Now().Add(timeout)
	var pending []byte
	var frames []ParentFrame
	buf := make([]byte, 0x10000)
	for len(frames) < want {
		if time.Now().After(deadline) {
			return frames, nil
		}
		ov := windows.Overlapped{HEvent: event}
		var got uint32
		readErr := windows.ReadFile(server, buf, &got, &ov)
		switch {
		case readErr == nil:
			// Completed inline.
		case errors.Is(readErr, windows.ERROR_IO_PENDING):
			wait := time.Until(deadline)
			if wait <= 0 {
				return frames, nil
			}
			ms := uint32(wait / time.Millisecond)
			if ms == 0 {
				ms = 1
			}
			if rc, werr := windows.WaitForSingleObject(event, ms); werr != nil || rc != windows.WAIT_OBJECT_0 {
				return frames, nil
			}
			if gerr := windows.GetOverlappedResult(server, &ov, &got, false); gerr != nil {
				if errors.Is(gerr, windows.ERROR_BROKEN_PIPE) || errors.Is(gerr, windows.ERROR_PIPE_NOT_CONNECTED) {
					return frames, nil
				}
				return frames, fmt.Errorf("wxhost: overlapped result: %w", gerr)
			}
		case errors.Is(readErr, windows.ERROR_BROKEN_PIPE), errors.Is(readErr, windows.ERROR_PIPE_NOT_CONNECTED):
			return frames, nil
		default:
			return frames, fmt.Errorf("wxhost: read channel: %w", readErr)
		}
		if got == 0 {
			// Zero transferred on an overlapped handle means the operation is still in flight, not
			// that the channel is empty; loop so the next WaitForSingleObject decides.
			continue
		}
		pending = append(pending, buf[:got]...)
		ready, rest, err := SplitParentFrames(pending, parentReaderCeiling, time.Now())
		if err != nil {
			return frames, err
		}
		frames = append(frames, ready...)
		pending = rest
	}
	return frames, nil
}

// WriteServerFrame writes one frame back to the server end. Both length fields are validated first
// because the peer drops a mismatched frame with no error the writer can observe.
func WriteServerFrame(channel NamedChannel, raw []byte) error {
	server, err := DuplicateServer(channel)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(server)
	if len(raw) < frameHeaderSize {
		return fmt.Errorf("%w: %d bytes, need at least %d", ErrFrameTooShort, len(raw), frameHeaderSize)
	}
	if head := le32(raw[0:4]); head != frameHeaderSize {
		return fmt.Errorf("%w: header size is %d, want %d", ErrFrameLengthMismatch, head, frameHeaderSize)
	}
	if total := le32(raw[4:8]); int(total) != len(raw) {
		return fmt.Errorf("%w: frame declares %d bytes but carries %d", ErrFrameLengthMismatch, total, len(raw))
	}
	var written uint32
	if err := windows.WriteFile(server, raw, &written, nil); err != nil {
		return fmt.Errorf("wxhost: write channel: %w", err)
	}
	if int(written) != len(raw) {
		return fmt.Errorf("wxhost: wrote %d of %d bytes", written, len(raw))
	}
	return nil
}
