package wxcdp

import (
	"context"
	"testing"
	"time"

	"golang.org/x/net/websocket"
)

func TestBindingSelectsOnlyUniqueOwnedConnection(t *testing.T) {
	b := New(nil)
	a, other, duplicate := new(websocket.Conn), new(websocket.Conn), new(websocket.Conn)
	b.peers[a], b.peers[other] = 42, 84
	b.miniapp = other
	if b.peerLocked(42) != a || b.peerLocked(84) != other {
		t.Fatal("PID selector did not resolve the intended connection")
	}
	for _, pid := range []uint32{0, 17} {
		if _, err := b.Bind(context.Background(), pid); err == nil {
			t.Fatalf("unverified PID %d reached fallback", pid)
		}
	}
	call, err := b.Bind(context.Background(), 42)
	if err != nil {
		t.Fatal(err)
	}
	b.peers[duplicate] = 42
	if _, err := b.Bind(context.Background(), 42); err == nil {
		t.Fatal("duplicate PID was not rejected")
	}
	if _, err := call("Page.captureScreenshot", nil, time.Second); err == nil {
		t.Fatal("pinned operation survived loss of unambiguous ownership")
	}
	delete(b.peers, a)
	if _, err := call("Page.captureScreenshot", nil, time.Second); err == nil {
		t.Fatal("pinned operation silently moved to a replacement connection")
	}
}
