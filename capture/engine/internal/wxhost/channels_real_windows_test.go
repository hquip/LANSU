//go:build windows

package wxhost

import (
	"fmt"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestNamedChannelsSeesARealHostPair scans this test process after opening a named pipe pair and
// requires the scan to report both ends with the right side. It is the only check that exercises the
// whole path - handle table, DuplicateHandle, NtQueryObject, FILE_PIPE_LOCAL_INFORMATION - against a
// kernel object the test itself created, so a layout error anywhere in it fails here rather than
// looking like "the host holds no channels".
func TestNamedChannelsSeesARealHostPair(t *testing.T) {
	server, client := newNamedPipePair(t)
	defer windows.CloseHandle(server)
	defer windows.CloseHandle(client)

	// Match this test's own pipe exactly. Every test in this package builds its name from the same
	// prefix plus t.Name(), so a prefix match can report a neighbouring test's pair - which is how this
	// test failed once inside the full suite while passing alone.
	want := "wxhost-channels-test-" + t.Name()

	var found *NamedChannel
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		got, err := NamedChannels([]uint32{windows.GetCurrentProcessId()})
		if err != nil {
			t.Fatalf("NamedChannels: %v", err)
		}
		for i := range got {
			if got[i].Name == want {
				found = &got[i]
				break
			}
		}
		if found != nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if found == nil {
		t.Fatalf("scan never reported %q, the pipe this test created", want)
	}
	if len(found.Ends) != 2 {
		t.Fatalf("channel %q has %d ends, want exactly the 2 this test opened", found.Name, len(found.Ends))
	}
	serverEnds := 0
	for _, e := range found.Ends {
		if e.PID != windows.GetCurrentProcessId() {
			t.Fatalf("end belongs to pid %d, want this process %d", e.PID, windows.GetCurrentProcessId())
		}
		if e.Handle == 0 {
			t.Fatalf("end reports handle 0 for channel %q", found.Name)
		}
		if e.Server {
			serverEnds++
		}
	}
	if serverEnds != 1 {
		t.Fatalf("channel %q reports %d server ends, want 1", found.Name, serverEnds)
	}
	fmt.Printf("scan: %s\n", found.Describe())
}
