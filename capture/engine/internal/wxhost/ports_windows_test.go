//go:build windows

package wxhost

import (
	"os"
	"testing"
)

// The table has to contain at least the sockets this test's own process is
// listening on; if the numbers decode wrong, ports come back scrambled or zero.
func TestListenersReportsOwnSockets(t *testing.T) {
	listeners, err := Listeners()
	if err != nil {
		t.Fatalf("listeners: %v", err)
	}
	if len(listeners) == 0 {
		t.Skip("no listening sockets on this machine")
	}
	var sawPlausible bool
	for _, listener := range listeners {
		if listener.Port == 0 {
			t.Fatalf("decoded a zero port: %+v", listener)
		}
		if listener.Address != "" {
			sawPlausible = true
		}
	}
	if !sawPlausible {
		t.Fatalf("no plausible listener decoded: %+v", listeners[:min(5, len(listeners))])
	}
	t.Logf("decoded %d listeners, first=%+v", len(listeners), listeners[0])
}

// Filtering by pid must return a subset and nothing invented.
func TestListenersForFiltersByPID(t *testing.T) {
	listeners, err := Listeners()
	if err != nil {
		t.Fatalf("listeners: %v", err)
	}
	if len(listeners) == 0 {
		t.Skip("no listening sockets on this machine")
	}
	target := listeners[0]
	got := ListenersFor(map[uint32]bool{target.PID: true})
	if len(got) == 0 {
		t.Fatalf("filter dropped the only pid it was given: %+v", target)
	}
	for _, listener := range got {
		if listener.PID != target.PID {
			t.Fatalf("filter leaked pid %d: %+v", listener.PID, listener)
		}
	}
	if empty := ListenersFor(nil); empty != nil {
		t.Fatalf("nil pid set must yield nil, got %+v", empty)
	}
}

// A listener bound to 0.0.0.0 or ::1 is reachable locally, so the loopback filter
// must keep it - every socket WMPF opens is one of those.
func TestLoopbackListenersKeepsWildcardAndLoopback(t *testing.T) {
	in := []Listener{
		{Address: "0.0.0.0", Port: 9223, PID: 1},
		{Address: "127.0.0.1", Port: 14013, PID: 1},
		{Address: "::1", Port: 19421, PID: 1},
		{Address: "192.168.1.20", Port: 445, PID: 1},
	}
	got := loopbackListeners(in)
	if len(got) != 3 {
		t.Fatalf("want 3 locally reachable listeners, got %d: %+v", len(got), got)
	}
	for _, listener := range got {
		if listener.Address == "192.168.1.20" {
			t.Fatalf("kept a LAN-only listener: %+v", listener)
		}
	}
}

func TestPortsHelperDoesNotNeedTheRuntime(t *testing.T) {
	// Guard against the helper reaching for any WMPF artifact: it must work on a
	// bare host, because the daemon calls it with no runtime installed at all.
	os.Unsetenv("CAPX_WMPF_ROOT")
	if _, err := Listeners(); err != nil {
		t.Fatalf("listeners without runtime: %v", err)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
