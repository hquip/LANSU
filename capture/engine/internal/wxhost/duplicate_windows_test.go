//go:build windows

package wxhost

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// TestDuplicateServerRefusesAnInProcessPair is the guard that keeps a reader off
// the host's private CreateMessagePipe pair. Duplicating that pair always
// succeeds - both ends are right there - so without this check the failure is
// silent: the reader gets bytes, reports success, and the browser never sees
// them.
func TestDuplicateServerRefusesAnInProcessPair(t *testing.T) {
	server, client := newNamedPipePair(t)
	defer windows.CloseHandle(server)
	defer windows.CloseHandle(client)
	c := NamedChannel{
		Name:         "mojo.inproc",
		Ends:         []ChannelEnd{{PID: windows.GetCurrentProcessId(), Handle: uint64(server), Server: true}},
		CrossProcess: false,
	}
	_, err := DuplicateServer(c)
	if err == nil {
		t.Fatal("DuplicateServer accepted a channel whose ends are in one process")
	}
	if !strings.Contains(err.Error(), "both ends in one process") {
		t.Fatalf("error = %v, want it to name the in-process condition", err)
	}
}

// TestDuplicateEndReportsAMissingHandle keeps a zero handle from turning into a
// DuplicateHandle call that would copy whatever happens to be at handle 0.
func TestDuplicateEndReportsAMissingHandle(t *testing.T) {
	if _, err := DuplicateEnd(ChannelEnd{PID: windows.GetCurrentProcessId(), Handle: 0}); err == nil {
		t.Fatal("DuplicateEnd accepted handle 0")
	}
	if _, err := DuplicateEnd(ChannelEnd{PID: 0, Handle: 0x10}); err == nil {
		t.Fatal("DuplicateEnd accepted pid 0")
	}
}

// TestDuplicateEndCopiesARealHandle is the positive path against a kernel object
// the test owns: the duplicate must be a distinct handle that still reports the
// same pipe state.
func TestDuplicateEndCopiesARealHandle(t *testing.T) {
	server, client := newNamedPipePair(t)
	defer windows.CloseHandle(server)
	defer windows.CloseHandle(client)

	dup, err := DuplicateEnd(ChannelEnd{PID: windows.GetCurrentProcessId(), Handle: uint64(server), Server: true})
	if err != nil {
		t.Fatalf("DuplicateEnd: %v", err)
	}
	defer windows.CloseHandle(dup)
	if dup == server {
		t.Fatal("DuplicateEnd returned the original handle instead of a copy")
	}
	if !pipeIsServer(dup) {
		t.Fatal("duplicate does not report itself as a server end")
	}
	if _, ok := pipeAvailable(dup); !ok {
		t.Fatal("duplicate does not answer FILE_PIPE_LOCAL_INFORMATION")
	}
}

// TestDuplicateServerPicksTheServerEnd uses a synthetic split channel: the server
// end is this process's real handle and the client end is attributed to another
// pid. DuplicateServer must take the server one, because reading the client side
// would consume exactly the frames the parent has to answer.
func TestDuplicateServerPicksTheServerEnd(t *testing.T) {
	server, client := newNamedPipePair(t)
	defer windows.CloseHandle(server)
	defer windows.CloseHandle(client)
	c := NamedChannel{
		Name: "mojo.split",
		Ends: []ChannelEnd{
			{PID: 4242, Handle: 0x999, Server: false},
			{PID: windows.GetCurrentProcessId(), Handle: uint64(server), Server: true},
		},
		CrossProcess: true,
	}
	dup, err := DuplicateServer(c)
	if err != nil {
		t.Fatalf("DuplicateServer: %v", err)
	}
	defer windows.CloseHandle(dup)
	if !pipeIsServer(dup) {
		t.Fatal("DuplicateServer copied the client end")
	}
}
