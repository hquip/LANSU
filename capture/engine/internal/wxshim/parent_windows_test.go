//go:build windows

package wxshim

import (
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// parentPipeName builds a unique pipe name so parallel runs and a stale previous run cannot collide.
func parentPipeName(t *testing.T) (server, client string) {
	t.Helper()
	base := fmt.Sprintf("capx-parent-%d-%d", windows.GetCurrentProcessId(), time.Now().UnixNano())
	return `\\.\pipe\` + base, `\\.\pipe\` + base
}

// newParentPipePair creates a server end with the same open mode the host's channel uses
// (PIPE_ACCESS_DUPLEX) and connects a client to it, which is the shape the reader has to serve: our
// process holds the server end, the browser holds the client end.
func newParentPipePair(t *testing.T) (server, client windows.Handle) {
	t.Helper()
	name, _ := parentPipeName(t)
	nameUTF16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	server, err = windows.CreateNamedPipe(
		nameUTF16,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		1, 0x10000, 0x10000, 0, nil,
	)
	if err != nil {
		t.Fatalf("CreateNamedPipe: %v", err)
	}
	var connectErr error
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		connectErr = windows.ConnectNamedPipe(server, nil)
	}()
	// The client has to open while ConnectNamedPipe is already waiting, otherwise the open can win
	// the race and the server never observes a connection.
	time.Sleep(20 * time.Millisecond)
	client, err = windows.CreateFile(
		nameUTF16,
		windows.GENERIC_READ|windows.GENERIC_WRITE,
		0, nil, windows.OPEN_EXISTING, 0, 0,
	)
	if err != nil {
		windows.CloseHandle(server)
		t.Fatalf("CreateFile: %v", err)
	}
	wg.Wait()
	if connectErr != nil {
		windows.CloseHandle(client)
		windows.CloseHandle(server)
		t.Fatalf("ConnectNamedPipe: %v", connectErr)
	}
	t.Cleanup(func() {
		windows.CloseHandle(client)
		windows.CloseHandle(server)
	})
	return server, client
}

func TestReadParentFrameReadsARealPipe(t *testing.T) {
	// This is the whole point of the file: a frame written by the peer must come back out of the
	// reader with its declared length intact. Everything else in this investigation was measured
	// through probes; this test is the part that runs without one.
	server, client := newParentPipePair(t)
	frame := buildFrame(0x4ab78011, 0x70, 0x1, 96)

	var n uint32
	if err := windows.WriteFile(client, frame, &n, nil); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if int(n) != len(frame) {
		t.Fatalf("wrote %d bytes, want %d", n, len(frame))
	}

	got, err := ReadParentFrame(server, make([]byte, 0x1000))
	if err != nil {
		t.Fatalf("ReadParentFrame: %v", err)
	}
	if got.Total != uint32(len(frame)) {
		t.Fatalf("Total = %d, want %d", got.Total, len(frame))
	}
	if got.Name != 0x4ab78011 {
		t.Fatalf("Name = 0x%x, want 0x4ab78011", got.Name)
	}
}

func TestParentPumpHandsEveryFrameToTheHandler(t *testing.T) {
	server, client := newParentPipePair(t)
	stop := make(chan struct{})
	var mu sync.Mutex
	var seen []ParentFrame
	errCh := make(chan error, 1)

	go func() {
		errCh <- ParentPump(server, stop, func(f ParentFrame) {
			mu.Lock()
			seen = append(seen, f)
			if len(seen) == 2 {
				close(stop)
			}
			mu.Unlock()
		})
	}()

	for i := 0; i < 2; i++ {
		frame := buildFrame(uint64(0x10+i), uint32(i), 0, 32)
		var n uint32
		if err := windows.WriteFile(client, frame, &n, nil); err != nil {
			t.Fatalf("WriteFile %d: %v", i, err)
		}
	}

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ParentPump: %v", err)
		}
	case <-time.After(5 * time.Second):
		close(stop)
		t.Fatal("ParentPump did not deliver two frames within five seconds")
	}

	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 2 {
		t.Fatalf("handler saw %d frames, want 2", len(seen))
	}
	if seen[0].Name != 0x10 || seen[1].Name != 0x11 {
		t.Fatalf("frame names = 0x%x, 0x%x", seen[0].Name, seen[1].Name)
	}
}

func TestReadParentFrameWithoutAChannelIsExplicit(t *testing.T) {
	// A nil channel must say so rather than block: "no channel" and "channel is silent" are the two
	// states this investigation kept confusing, so they get different errors.
	if _, err := ReadParentFrame(windows.InvalidHandle, make([]byte, 64)); err != ErrNoParentChannel {
		t.Fatalf("err = %v, want ErrNoParentChannel", err)
	}
	if _, err := ReadParentFrame(0, make([]byte, 64)); err != ErrNoParentChannel {
		t.Fatalf("err = %v, want ErrNoParentChannel", err)
	}
}

func TestParentPumpEndsQuietlyWhenThePeerCloses(t *testing.T) {
	// The browser exits on its own about ten seconds after bring-up when nothing drives it. If that
	// surfaced as a pump error, every normal run would report a failure and the real faults would be
	// indistinguishable from the ordinary end of a session.
	server, client := newParentPipePair(t)
	stop := make(chan struct{})
	defer close(stop)

	var mu sync.Mutex
	var seen int
	errCh := make(chan error, 1)
	go func() {
		errCh <- ParentPump(server, stop, func(ParentFrame) {
			mu.Lock()
			seen++
			mu.Unlock()
		})
	}()

	frame := buildFrame(0x4ab78011, 0x70, 0x1, 96)
	var n uint32
	if err := windows.WriteFile(client, frame, &n, nil); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	// Give the pump time to consume the frame before the close turns the next read into an error.
	time.Sleep(100 * time.Millisecond)
	windows.CloseHandle(client)

	select {
	case err := <-errCh:
		if err != nil {
			t.Fatalf("ParentPump reported %v for an ordinary peer close", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("ParentPump did not notice the peer closing")
	}
	mu.Lock()
	defer mu.Unlock()
	if seen != 1 {
		t.Fatalf("handler saw %d frames before the close, want 1", seen)
	}
}

func TestIsClosedChannelDistinguishesFaults(t *testing.T) {
	if !IsClosedChannel(ErrChannelClosed) {
		t.Fatal("the reader's own close sentinel must count as a close")
	}
	if !IsClosedChannel(windows.ERROR_BROKEN_PIPE) {
		t.Fatal("ERROR_BROKEN_PIPE must count as a close")
	}
	if IsClosedChannel(windows.ERROR_ACCESS_DENIED) {
		t.Fatal("ERROR_ACCESS_DENIED is a fault, not a close; swallowing it would hide a real failure")
	}
	if IsClosedChannel(nil) {
		t.Fatal("nil is not a close")
	}
}

func TestWriteParentFrameRoundTripsThroughTheReader(t *testing.T) {
	// The parent side needs both directions to be a peer. This checks the writer against the reader
	// over a real pipe, so a header mistake on the way out fails here instead of looking like a
	// browser that refused the answer.
	server, client := newParentPipePair(t)
	out := buildFrame(0x4ab78011, 0x70, 0x1, 96)
	if err := WriteParentFrame(server, out); err != nil {
		t.Fatalf("WriteParentFrame: %v", err)
	}

	buf := make([]byte, 0x1000)
	var n uint32
	if err := windows.ReadFile(client, buf, &n, nil); err != nil {
		t.Fatalf("ReadFile on the client end: %v", err)
	}
	got, err := ParseParentFrame(buf[:n], time.Now())
	if err != nil {
		t.Fatalf("ParseParentFrame: %v", err)
	}
	if got.Name != 0x4ab78011 || got.Total != uint32(len(out)) {
		t.Fatalf("round trip produced name=0x%x total=%d", got.Name, got.Total)
	}
}

func TestWriteParentFrameRejectsAMismatchedLength(t *testing.T) {
	// A receiver drops these silently, so the sender has to be the one that complains.
	server, _ := newParentPipePair(t)
	bad := buildFrame(0x1, 0x10, 0, 32)
	bad[4] = byte(len(bad) + 8)
	if err := WriteParentFrame(server, bad); err == nil {
		t.Fatal("WriteParentFrame sent a frame whose declared total disagrees with its size")
	} else if !strings.Contains(err.Error(), "declares") {
		t.Fatalf("unexpected error text: %v", err)
	}
}

func TestWriteParentFrameWithoutAChannelIsExplicit(t *testing.T) {
	if err := WriteParentFrame(0, buildFrame(1, 0, 0, 0)); err != ErrNoParentChannel {
		t.Fatalf("err = %v, want ErrNoParentChannel", err)
	}
}
