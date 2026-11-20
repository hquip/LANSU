//go:build windows

package cliapp

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// Console input mode bits (wincon.h). Defined locally so the reader does not
// depend on whether a given x/sys/windows version exports each one.
const (
	enableProcessedInput = 0x0001
	enableLineInput      = 0x0002
	enableEchoInput      = 0x0004
	enableWindowInput    = 0x0008
	enableMouseInput     = 0x0010
)

const (
	keyEventType   = 0x0001 // INPUT_RECORD.EventType == KEY_EVENT
	vkEscape       = 0x1B   // VK_ESCAPE
	waitObject0    = 0x00000000
	waitTimeoutVal = 0x00000102
)

var (
	modKernel32           = windows.NewLazySystemDLL("kernel32.dll")
	procReadConsoleInputW = modKernel32.NewProc("ReadConsoleInputW")
)

// keyEventRecord mirrors KEY_EVENT_RECORD (wincon.h). The union tail
// (UnicodeChar) is represented by a single uint16 since only the virtual key
// code and key-down flag are inspected.
type keyEventRecord struct {
	bKeyDown          int32
	wRepeatCount      uint16
	wVirtualKeyCode   uint16
	wVirtualScanCode  uint16
	unicodeChar       uint16
	dwControlKeyState uint32
}

// inputRecord mirrors INPUT_RECORD: a 2-byte event type, 2 bytes of padding to
// the union's 4-byte alignment, then a 16-byte payload large enough to hold the
// biggest event record read here (KEY_EVENT_RECORD).
type inputRecord struct {
	eventType uint16
	_         uint16
	payload   [16]byte
}

// consoleKeyReader reads discrete key events from a Windows console. It drops
// line buffering, echo, and mouse/window noise so WaitForSingleObject only
// wakes on keys, but KEEPS processed input so Ctrl+C still raises SIGINT through
// the existing interrupt path — this reader handles Esc only.
type consoleKeyReader struct {
	handle   windows.Handle
	origMode uint32
}

func newConsoleKeyReader(fd uintptr) (*consoleKeyReader, error) {
	handle := windows.Handle(fd)
	var mode uint32
	if err := windows.GetConsoleMode(handle, &mode); err != nil {
		// Not a console (redirected/piped stdin): unsupported → no-op watcher.
		return nil, err
	}
	newMode := mode
	newMode &^= enableLineInput | enableEchoInput | enableMouseInput | enableWindowInput
	newMode |= enableProcessedInput
	if err := windows.SetConsoleMode(handle, newMode); err != nil {
		return nil, err
	}
	return &consoleKeyReader{handle: handle, origMode: mode}, nil
}

// poll waits up to timeoutMs for input and reports whether a standalone Esc
// key-down event arrived. A timeout returns (false, nil) so the caller can
// re-check its stop channel; non-key and non-Esc events are consumed and
// ignored.
func (c *consoleKeyReader) poll(timeoutMs uint32) (bool, error) {
	event, err := windows.WaitForSingleObject(c.handle, timeoutMs)
	if err != nil {
		return false, err
	}
	if event != waitObject0 {
		return false, nil // timeout (or abandoned): nothing to read
	}
	var record inputRecord
	var read uint32
	r, _, callErr := procReadConsoleInputW.Call(
		uintptr(c.handle),
		uintptr(unsafe.Pointer(&record)),
		1,
		uintptr(unsafe.Pointer(&read)),
	)
	if r == 0 {
		return false, callErr
	}
	if read == 0 || record.eventType != keyEventType {
		return false, nil
	}
	key := (*keyEventRecord)(unsafe.Pointer(&record.payload[0]))
	if key.bKeyDown != 0 && key.wVirtualKeyCode == vkEscape {
		return true, nil
	}
	return false, nil
}

// close restores the console mode captured at construction.
func (c *consoleKeyReader) close() error {
	return windows.SetConsoleMode(c.handle, c.origMode)
}
