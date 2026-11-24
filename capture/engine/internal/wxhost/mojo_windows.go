//go:build windows

package wxhost

// Mojolicious detail that cost several rounds: the platform channel is NOT an
// anonymous pipe.
//
// Chromium's Windows platform channel (mojo/public/cpp/platform/
// named_platform_channel_win.cc) creates a *named* pipe with these exact
// parameters, and the shim carries the literal 0x40080003 next to its
// CreateNamedPipeW call:
//
//	dwOpenMode = FILE_FLAG_OVERLAPPED        (0x40000000)
//	           | FILE_FLAG_FIRST_PIPE_INSTANCE (0x00080000)
//	           | PIPE_ACCESS_DUPLEX            (0x00000003)
//	           = 0x40080003
//	dwPipeMode = PIPE_TYPE_MESSAGE           (0x00000004)
//	           | PIPE_READMODE_MESSAGE         (0x00000002)
//	           | PIPE_REJECT_REMOTE_CLIENTS    (0x00000008)
//	           = 0x0000000E
//
// With an anonymous, byte-mode, non-overlapped CreatePipe the host performs no
// I/O on the handle at all: mojo issues overlapped reads, the first one fails
// against a non-overlapped handle, and the endpoint is torn down before any
// frame is written. That presents as "the child never touches the channel",
// which is what earlier measurements concluded.
//
// Measured with the real flags (build 25819, per-instance fresh root dir):
//
//	host writes  80-byte bootstrap frame
//	  10 00 00 00 | 50 00 00 00 | <8-byte name hash> | 18 00 01 00 | ...
//	then blocks in ReadFile waiting for the peer's invitation
//
// Feeding the exact 112-byte frame that Weixin.exe sends at the same point
// makes the host consume it and write a reply, so the handshake really runs in
// our own process. What is still missing upstream is a peer that can mint a
// *valid* invitation (it carries duplicated handle values that only the real
// parent can produce), not the channel itself.

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	// mojoPipeOpenMode mirrors FILE_FLAG_OVERLAPPED |
	// FILE_FLAG_FIRST_PIPE_INSTANCE | PIPE_ACCESS_DUPLEX.
	mojoPipeOpenMode = 0x40080003
	// mojoPipeMode mirrors PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE |
	// PIPE_REJECT_REMOTE_CLIENTS.
	mojoPipeMode = 0x0000000E

	// mojoFramePrefix is the fixed dword at offset 0 of every channel frame;
	// offset 4 holds the frame's total byte length.
	mojoFramePrefix = 0x10

	mojoFrameBuffer = 64 << 10
	// mojoFrameKeep bounds how many frames a Session retains for inspection.
	mojoFrameKeep = 24
)

// Frame is one captured platform-channel frame.
type Frame struct {
	Dir    string    `json:"dir"` // "in" (host -> us) or "out" (us -> host)
	Bytes  int       `json:"bytes"`
	Prefix string    `json:"prefix"` // first bytes, hex
	Header string    `json:"header"` // decoded dword0/dword1/name/size/flags
	At     time.Time `json:"at"`
}

// ChannelStatus is the externally visible state of the platform channel.
type ChannelStatus struct {
	// Pipe is the named-pipe path, for attaching a debugger or a replay tool.
	Pipe string `json:"pipe"`
	// ChildHandle is the value handed to the host.
	ChildHandle uint64 `json:"child_handle"`
	// Sent / Recv count frames in each direction. Recv > 0 means the host
	// opened the conversation, i.e. mojo accepted the channel.
	Sent int `json:"sent"`
	Recv int `json:"recv"`
	// Frames is the retained tail, newest last.
	Frames []Frame `json:"frames,omitempty"`
	// Notes are channel-level errors worth surfacing rather than logging.
	Notes []string `json:"notes,omitempty"`
	// Verdict summarises the handshake.
	Verdict string `json:"verdict"`
}

// status builds the ChannelStatus snapshot.
func (c *mojoChannel) status() *ChannelStatus {
	frames, notes, sent, recv := c.snapshot()
	st := &ChannelStatus{
		Pipe:        c.name,
		ChildHandle: uint64(c.client),
		Sent:        sent,
		Recv:        recv,
		Frames:      frames,
		Notes:       notes,
	}
	switch {
	case recv > 0 && sent > 0:
		st.Verdict = "handshake-in-progress"
	case recv > 0:
		st.Verdict = "host-spoke-awaiting-reply"
	case sent > 0:
		st.Verdict = "parent-spoke-host-silent"
	default:
		st.Verdict = "silent"
	}
	return st
}

// mojoChannel owns both ends of the platform pipe.
//
// The parent keeps the duplex server end and pumps it with overlapped I/O; the
// child receives the client end, which must stay inheritable and must never be
// opened in byte mode.
type mojoChannel struct {
	server windows.Handle // our end
	client windows.Handle // child's end
	name   string

	mu     sync.Mutex
	frames []Frame
	notes  []string
	sent   int
	recv   int
	closed bool

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup

	// replay, when set, is written back automatically as soon as the host
	// produces its bootstrap frame. The host blocks in ReadFile from that
	// moment, and its idle timer only gives about ten seconds, so a manual
	// replay arrives too late in practice: the process has already exited
	// before an operator can paste a captured frame.
	replay     []byte
	replayDone bool
}

// createMojoChannel builds the platform channel and leaves the client end
// inheritable so CreateProcess can hand it to the host.
func createMojoChannel() (*mojoChannel, error) {
	name := fmt.Sprintf(`\\.\pipe\capx-mojo-%d-%d`, windows.GetCurrentProcessId(), time.Now().UnixNano()%1e9)
	namePtr, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	// Inheritable so the client end survives CreateProcess; the server end is
	// cleared below.
	sa := windows.SecurityAttributes{
		Length:        uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		InheritHandle: 1,
	}
	server, err := windows.CreateNamedPipe(namePtr, mojoPipeOpenMode, mojoPipeMode,
		1, mojoFrameBuffer, mojoFrameBuffer, 0, &sa)
	if err != nil {
		return nil, fmt.Errorf("CreateNamedPipe: %w", err)
	}
	// Connecting our own client end immediately turns ConnectNamedPipe from a
	// blocking wait into ERROR_PIPE_CONNECTED, so the pair is ready before the
	// child is even created.
	client, err := windows.CreateFile(namePtr,
		windows.GENERIC_READ|windows.GENERIC_WRITE, 0, &sa,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OVERLAPPED, 0)
	if err != nil {
		windows.CloseHandle(server)
		return nil, fmt.Errorf("CreateFile client end: %w", err)
	}
	if err := windows.ConnectNamedPipe(server, nil); err != nil &&
		!errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
		windows.CloseHandle(server)
		windows.CloseHandle(client)
		return nil, fmt.Errorf("ConnectNamedPipe: %w", err)
	}
	// The child must not inherit our server end.
	_ = windows.SetHandleInformation(server, windows.HANDLE_FLAG_INHERIT, 0)
	return &mojoChannel{
		server: server,
		client: client,
		name:   name,
		stop:   make(chan struct{}),
	}, nil
}

// childHandle is the raw handle value to pass as
// --mojo-platform-channel-handle.
func (c *mojoChannel) childHandle() windows.Handle { return c.client }

// start launches the overlapped reader. Frames the host writes are recorded;
// nothing is answered automatically, because a reply has to be a valid
// invitation and only a real broker can mint one.
func (c *mojoChannel) start() {
	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		c.readLoop()
	}()
}

func (c *mojoChannel) readLoop() {
	event, err := windows.CreateEvent(nil, 1 /*manual reset*/, 0, nil)
	if err != nil {
		c.note("CreateEvent: " + err.Error())
		return
	}
	defer windows.CloseHandle(event)

	buf := make([]byte, mojoFrameBuffer)
	for {
		select {
		case <-c.stop:
			return
		default:
		}
		ov := windows.Overlapped{}
		ov.HEvent = event
		var done uint32
		err := windows.ReadFile(c.server, buf, &done, &ov)
		if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
			if errors.Is(err, windows.ERROR_BROKEN_PIPE) || errors.Is(err, windows.ERROR_OPERATION_ABORTED) {
				return
			}
			c.note("ReadFile setup: " + err.Error())
			return
		}
		if errors.Is(err, windows.ERROR_IO_PENDING) {
			// Bounded wait so stop() is honoured.
			ev, werr := windows.WaitForSingleObject(event, 1000)
			if werr != nil || ev == uint32(windows.WAIT_TIMEOUT) {
				_ = windows.CancelIoEx(c.server, &ov)
				select {
				case <-c.stop:
					return
				default:
					continue
				}
			}
			if gerr := windows.GetOverlappedResult(c.server, &ov, &done, false); gerr != nil {
				if errors.Is(gerr, windows.ERROR_OPERATION_ABORTED) {
					select {
					case <-c.stop:
						return
					default:
						continue
					}
				}
				c.note("GetOverlappedResult: " + gerr.Error())
				return
			}
		}
		if done == 0 {
			continue
		}
		c.record("in", buf[:done])
		c.maybeReplay()
	}
}

// maybeReplay answers the host's bootstrap frame with a configured invitation.
//
// It runs inside the reader goroutine, right after the first inbound frame: the
// host is blocked in ReadFile at that instant, and anything later competes with
// the runtime's own ten-second idle shutdown.
func (c *mojoChannel) maybeReplay() {
	c.mu.Lock()
	raw := c.replay
	fired := c.replayDone
	if fired || len(raw) == 0 {
		c.mu.Unlock()
		return
	}
	c.replayDone = true
	c.mu.Unlock()
	if err := c.send(raw); err != nil {
		c.note("replay: " + err.Error())
		return
	}
	c.note(fmt.Sprintf("replayed %d-byte invitation after bootstrap", len(raw)))
}

// setReplay arms the automatic answer. Arming after the bootstrap frame has
// already arrived still works because the next inbound frame triggers it.
func (c *mojoChannel) setReplay(raw []byte) {
	c.mu.Lock()
	c.replay = raw
	c.replayDone = false
	c.mu.Unlock()
}

// record stores a frame with a decoded header so a status poll can show what
// the two sides are saying without a debugger.
func (c *mojoChannel) record(dir string, raw []byte) {
	f := Frame{Dir: dir, Bytes: len(raw), At: time.Now(), Header: describeFrame(raw)}
	n := len(raw)
	if n > 32 {
		n = 32
	}
	f.Prefix = hex.EncodeToString(raw[:n])
	c.mu.Lock()
	c.frames = append(c.frames, f)
	if len(c.frames) > mojoFrameKeep {
		c.frames = c.frames[len(c.frames)-mojoFrameKeep:]
	}
	if dir == "in" {
		c.recv++
	} else {
		c.sent++
	}
	c.mu.Unlock()
}

// describeFrame decodes the four fields every platform-channel frame starts
// with: header length, total length, the message's 8-byte name hash, then the
// payload size and flags.
func describeFrame(raw []byte) string {
	if len(raw) < 16 {
		return fmt.Sprintf("short(%d)", len(raw))
	}
	head := binary.LittleEndian.Uint32(raw[0:4])
	total := binary.LittleEndian.Uint32(raw[4:8])
	name := hex.EncodeToString(raw[8:16])
	size, flags := uint32(0), uint32(0)
	if len(raw) >= 24 {
		size = binary.LittleEndian.Uint32(raw[16:20])
		flags = binary.LittleEndian.Uint32(raw[20:24])
	}
	verdict := ""
	if head != mojoFramePrefix {
		verdict = " unexpected-header"
	}
	if int(total) != len(raw) {
		verdict += fmt.Sprintf(" len-mismatch(total=%d)", total)
	}
	return fmt.Sprintf("hdr=%d total=%d name=%s size=%d flags=0x%x%s",
		head, total, name, size, flags, verdict)
}

// validateFrame rejects a platform-channel frame whose declared total length disagrees with
// its actual size.
//
// Every frame starts with a 16-byte header whose second dword is the total frame length.
// Receivers allocate by that field and drop a frame that cannot fill it, and they do so
// without surfacing an error to the writer: WriteFile returns success, the bytes vanish, and
// the handshake silently never advances. A truncated replay therefore looks identical to a
// replay the host refused for a protocol reason, which is a several-hour detour. The captured
// official invitation is 112 bytes and its header says 112; a hand-copied constant that comes
// out at 111 is exactly the mistake this guards.
func validateFrame(raw []byte) error {
	if len(raw) < 16 {
		return fmt.Errorf("frame too short: %d bytes, need at least 16", len(raw))
	}
	if head := binary.LittleEndian.Uint32(raw[0:4]); int(head) != mojoFramePrefix {
		return fmt.Errorf("frame header size is %d, want %d", head, mojoFramePrefix)
	}
	if total := binary.LittleEndian.Uint32(raw[4:8]); int(total) != len(raw) {
		return fmt.Errorf("frame declares %d bytes but carries %d", total, len(raw))
	}
	return nil
}

// send writes one frame to the host. Used to replay a captured invitation.
func (c *mojoChannel) send(raw []byte) error {
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(event)
	ov := windows.Overlapped{}
	ov.HEvent = event
	var done uint32
	err = windows.WriteFile(c.server, raw, &done, &ov)
	if err != nil && !errors.Is(err, windows.ERROR_IO_PENDING) {
		return err
	}
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		if _, werr := windows.WaitForSingleObject(event, 2000); werr != nil {
			return werr
		}
		if gerr := windows.GetOverlappedResult(c.server, &ov, &done, false); gerr != nil {
			return gerr
		}
	}
	c.record("out", raw)
	return nil
}

func (c *mojoChannel) note(s string) {
	c.mu.Lock()
	c.notes = append(c.notes, s)
	if len(c.notes) > 12 {
		c.notes = c.notes[len(c.notes)-12:]
	}
	c.mu.Unlock()
}

// snapshot returns the retained frames and notes for a Status response.
func (c *mojoChannel) snapshot() ([]Frame, []string, int, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	frames := make([]Frame, len(c.frames))
	copy(frames, c.frames)
	notes := make([]string, len(c.notes))
	copy(notes, c.notes)
	return frames, notes, c.sent, c.recv
}

// close tears the channel down, aborting any pending read first.
func (c *mojoChannel) close() {
	c.stopOnce.Do(func() { close(c.stop) })
	_ = windows.CancelIoEx(c.server, nil)
	c.wg.Wait()
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	for _, h := range []windows.Handle{c.server, c.client} {
		if h != 0 {
			windows.CloseHandle(h)
		}
	}
}
