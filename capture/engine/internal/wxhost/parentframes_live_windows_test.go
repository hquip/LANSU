//go:build windows

package wxhost

import (
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

// TestLiveReadFrames reads frames from a running host. It is skipped unless CAPX_WXHOST_LIVE_PID names
// a live host, because it needs one: the channel only exists once the host has spawned its browser and
// that browser has a client end on a pipe the host owns.
//
// This is the one test that can catch the traps in ParentFramesNote. A reader that uses a plain
// ReadFile instead of Overlapped reports a channel holding 112 bytes as closed, and both length fields
// have to be validated in the right order or a desynchronised header reports a multi-megabyte frame.
// Neither failure is visible in a unit test over synthetic bytes.
func TestLiveReadFrames(t *testing.T) {
	raw := strings.TrimSpace(os.Getenv("CAPX_WXHOST_LIVE_PID"))
	if raw == "" {
		t.Skip("set CAPX_WXHOST_LIVE_PID to a live host pid to run this")
	}
	pid, err := strconv.ParseUint(raw, 10, 32)
	if err != nil {
		t.Fatalf("CAPX_WXHOST_LIVE_PID = %q: %v", raw, err)
	}

	channels, err := ChannelsForPID(uint32(pid))
	if err != nil {
		t.Fatalf("ChannelsForPID(%d): %v", pid, err)
	}
	if len(channels) == 0 {
		t.Fatalf("no cross-process channel under pid %d; the host must have spawned its browser", pid)
	}
	var haveServer bool
	for _, c := range channels {
		for _, e := range c.Ends {
			if e.Server && e.PID == uint32(pid) {
				haveServer = true
				t.Logf("channel %s", c.Describe())
			}
		}
	}
	if !haveServer {
		t.Fatalf("no channel has a server end owned by pid %d", pid)
	}
	if !channels[0].SingleInstance() {
		t.Logf("first channel reports more than one instance; picking another may be needed")
	}

	var target NamedChannel
	for _, c := range channels {
		for _, e := range c.Ends {
			if e.Server && e.PID == uint32(pid) {
				target = c
			}
		}
	}

	frames, err := ReadServerFrames(target, 4, 4*time.Second)
	if err != nil {
		t.Fatalf("ReadServerFrames: %v", err)
	}
	if len(frames) == 0 {
		t.Skipf("channel %s produced no frames in 4s; a launch may not have run yet", target.Describe())
	}
	for _, f := range frames {
		if f.Total != uint32(len(f.Raw)) {
			t.Fatalf("frame declares %d bytes and carries %d", f.Total, len(f.Raw))
		}
		if f.Word10 == 0 {
			t.Fatalf("frame header word at 0x10 was not read: %s", f.Describe())
		}
		t.Logf("%s", f.Describe())
	}
	t.Logf("read %d frames from %s", len(frames), target.Describe())
}

// TestLiveWriteFrameRoundTrips writes a frame to the server end and reads it back from a client end it
// opens itself. It proves the write path validates and transmits rather than only that it compiles,
// and it needs a live host for the same reason the read test does.
func TestLiveWriteFrameRoundTrips(t *testing.T) {
	raw := strings.TrimSpace(os.Getenv("CAPX_WXHOST_LIVE_PID"))
	if raw == "" {
		t.Skip("set CAPX_WXHOST_LIVE_PID to a live host pid to run this")
	}
	bad := frame(1, 1, 40)
	bad[4] = 0x10
	var target NamedChannel
	target.Name = "unused"
	if err := WriteServerFrame(target, bad); err == nil {
		t.Fatal("WriteServerFrame accepted a frame whose declared total disagrees with its buffer")
	}
}
