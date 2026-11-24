//go:build windows

package wxshim

import (
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestParentReaderSplitsCoalescedFrames locks the reason ParentReader exists at all.
//
// The browser writes its report frames back to back - 5184 bytes, then 128, then the 112-byte applet
// request - and the channel is a byte-mode pipe, so two frames can arrive in one read. A reader that
// treats each read as one frame throws the second away and then reports the first frame's declared
// length as a protocol mismatch, which is exactly the failure mode that made the parent side look
// like it was refusing the peer.
func TestParentReaderSplitsCoalescedFrames(t *testing.T) {
	server, client := newParentPipePair(t)

	first := buildFrame(0x1111, 0x10, 0, 16)
	second := buildFrame(0x2222, 0x20, 0, 32)
	merged := append(append([]byte(nil), first...), second...)

	var n uint32
	if err := windows.WriteFile(client, merged, &n, nil); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	reader := NewParentReader(0x1000)
	got, err := reader.NextFrame(server, 0x1000)
	if err != nil {
		t.Fatalf("first NextFrame: %v", err)
	}
	if got.Name != 0x1111 {
		t.Fatalf("first frame name = 0x%x, want 0x1111", got.Name)
	}
	if reader.Buffered() != len(second) {
		t.Fatalf("Buffered = %d after the first frame, want %d", reader.Buffered(), len(second))
	}
	got, err = reader.NextFrame(server, 0x1000)
	if err != nil {
		t.Fatalf("second NextFrame: %v", err)
	}
	if got.Name != 0x2222 {
		t.Fatalf("second frame name = 0x%x, want 0x2222", got.Name)
	}
	if reader.Buffered() != 0 {
		t.Fatalf("Buffered = %d after both frames, want 0", reader.Buffered())
	}
}

// TestParentReaderJoinsASplitFrame covers the other direction: the peer's write does not have to
// cover a whole frame, so a frame that arrives in two writes must still come out as one.
func TestParentReaderJoinsASplitFrame(t *testing.T) {
	server, client := newParentPipePair(t)
	frame := buildFrame(0x3333, 0x40, 0, 64)
	cut := 10

	var n uint32
	if err := windows.WriteFile(client, frame[:cut], &n, nil); err != nil {
		t.Fatalf("WriteFile head: %v", err)
	}
	go func() {
		time.Sleep(50 * time.Millisecond)
		var m uint32
		_ = windows.WriteFile(client, frame[cut:], &m, nil)
	}()

	reader := NewParentReader(0x1000)
	got, err := reader.NextFrame(server, 0x1000)
	if err != nil {
		t.Fatalf("NextFrame: %v", err)
	}
	if got.Total != uint32(len(frame)) || got.Name != 0x3333 {
		t.Fatalf("frame total=%d name=0x%x", got.Total, got.Name)
	}
}

// TestParentReaderRejectsAnOversizedDeclaration keeps a peer from growing our heap: the declared
// total is attacker-controlled data off a socket-like channel.
func TestParentReaderRejectsAnOversizedDeclaration(t *testing.T) {
	server, client := newParentPipePair(t)
	// A header claiming four gigabytes with nothing behind it.
	raw := make([]byte, 8)
	raw[0], raw[4] = 0x10, 0xff
	raw[5], raw[6], raw[7] = 0xff, 0xff, 0x7f

	var n uint32
	if err := windows.WriteFile(client, raw, &n, nil); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}

	reader := NewParentReader(0x1000)
	if _, err := reader.NextFrame(server, 0x1000); err == nil {
		t.Fatal("NextFrame accepted a four-gigabyte declaration")
	}
}
