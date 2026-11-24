//go:build windows

package wxhost

import (
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// newCrossProcessPipe is not possible inside one test binary, so the fixture here is an in-process
// pair: it proves the scan finds a named pipe at all and that it reports the ends it sees. The
// cross-process claim is covered by Describe/CrossProcessPipes, which is pure bookkeeping.
func newNamedPipePair(t *testing.T) (server, client windows.Handle) {
	t.Helper()
	return newNamedPipePairSuffix(t, "")
}

// newNamedPipePairSuffix builds the pair under a caller-chosen name suffix. A test that needs its own
// pipe cannot reuse the test name: Windows allows one instance of this name, so a second CreateNamedPipe
// on it fails with "All pipe instances are busy" while the earlier pair is still open.
func newNamedPipePairSuffix(t *testing.T, suffix string) (server, client windows.Handle) {
	t.Helper()
	name := `\\.\pipe\wxhost-channels-test-` + t.Name() + suffix
	utf16, err := windows.UTF16PtrFromString(name)
	if err != nil {
		t.Fatalf("UTF16PtrFromString: %v", err)
	}
	server, err = windows.CreateNamedPipe(utf16,
		windows.PIPE_ACCESS_DUPLEX,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT,
		1, 0x1000, 0x1000, 0, nil)
	if err != nil {
		t.Fatalf("CreateNamedPipe: %v", err)
	}
	done := make(chan struct{})
	go func() {
		_ = windows.ConnectNamedPipe(server, nil)
		close(done)
	}()
	client, err = windows.CreateFile(utf16, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		windows.CloseHandle(server)
		t.Fatalf("CreateFile: %v", err)
	}
	<-done
	return server, client
}

func TestNamedChannelsFindsTheEndsOfAnOpenPipe(t *testing.T) {
	server, client := newNamedPipePair(t)
	defer windows.CloseHandle(server)
	defer windows.CloseHandle(client)

	got, err := NamedChannels([]uint32{windows.GetCurrentProcessId()})
	if err != nil {
		t.Fatalf("NamedChannels: %v", err)
	}
	// Exact name: other tests in this package open pipes built from the same prefix, so a substring
	// match can inspect a neighbour's pair and report the wrong end counts.
	want := "wxhost-channels-test-" + t.Name()
	var found *NamedChannel
	for i := range got {
		if got[i].Name == want {
			found = &got[i]
			break
		}
	}
	if found == nil {
		t.Fatalf("scan of %d channels did not include %q", len(got), want)
	}
	if len(found.Ends) < 2 {
		t.Fatalf("channel %q reported %d ends, want at least 2", found.Name, len(found.Ends))
	}
	// Both ends belong to this process, so this fixture must NOT look cross-process. If it did, the
	// cross-process test below would be meaningless.
	if found.CrossProcess {
		t.Fatalf("channel %q reported cross-process while both ends are in this process", found.Name)
	}
	servers := 0
	for _, e := range found.Ends {
		if e.Server {
			servers++
		}
	}
	if servers != 1 {
		t.Fatalf("channel %q reported %d server ends, want exactly 1", found.Name, servers)
	}
}

func TestNamedChannelsIgnoresPidsItWasNotAsked(t *testing.T) {
	server, client := newNamedPipePair(t)
	defer windows.CloseHandle(server)
	defer windows.CloseHandle(client)

	// Asking about a pid that certainly is not this one must not return this process's pipes: the
	// walk filters by owner, and filtering wrongly would make every scan report the whole machine.
	got, err := NamedChannels([]uint32{4})
	if err != nil {
		t.Fatalf("NamedChannels: %v", err)
	}
	for _, c := range got {
		if strings.Contains(c.Name, "wxhost-channels-test") {
			t.Fatalf("scan for pid 4 returned this process's pipe %q", c.Name)
		}
	}
}

func TestNamedChannelsGroupsByObjectIdentityNotByName(t *testing.T) {
	// Both ends of one fixture must report the same identity, because that equality is what makes
	// "one pipe with two grips" distinguishable from "two pipes that happen to share a name". The
	// fixture is created under two distinct suffixes: reusing the test name would collide with the
	// pair the earlier tests leave behind for the duration of the package run.
	server, client := newNamedPipePairSuffix(t, "-identity")
	defer windows.CloseHandle(server)
	defer windows.CloseHandle(client)

	got, err := NamedChannels([]uint32{windows.GetCurrentProcessId()})
	if err != nil {
		t.Fatalf("NamedChannels: %v", err)
	}
	want := "wxhost-channels-test-" + t.Name() + "-identity"
	for _, c := range got {
		if c.Name != want {
			continue
		}
		var id int64
		for _, e := range c.Ends {
			if e.ObjectID == 0 {
				t.Fatalf("end of %q has no object id", c.Name)
			}
			if id == 0 {
				id = e.ObjectID
				continue
			}
			if e.ObjectID != id {
				t.Fatalf("ends of one pipe report different object ids: %d and %d", id, e.ObjectID)
			}
		}
		return
	}
	t.Fatalf("scan of %d channels did not include %q", len(got), want)
}

func TestCrossProcessPipesKeepsOnlySplitChannels(t *testing.T) {
	channels := []NamedChannel{
		{Name: "mojo.inproc", Ends: []ChannelEnd{{PID: 10, Server: true}, {PID: 10}}, CrossProcess: false},
		{Name: "mojo.split", Ends: []ChannelEnd{{PID: 10, Server: true}, {PID: 20}}, CrossProcess: true},
	}
	got := CrossProcessPipes(channels)
	if len(got) != 1 || got[0].Name != "mojo.split" {
		t.Fatalf("CrossProcessPipes = %+v, want only mojo.split", got)
	}
}

func TestChannelDescribeNamesEveryEnd(t *testing.T) {
	c := NamedChannel{
		Name: "mojo.1.2.3",
		Ends: []ChannelEnd{
			{PID: 7, Handle: 0x2f8, Server: true, Instances: 1, MaxInstances: 1, State: 3},
			{PID: 9, Handle: 0x31c, Instances: 1, MaxInstances: 1, State: 3},
		},
		CrossProcess: true,
	}
	desc := c.Describe()
	for _, want := range []string{"mojo.1.2.3", "server(pid=7 h=0x2f8", "client(pid=9 h=0x31c",
		"cur=1 max=1 state=3", "cross-process", "obj=0"} {
		if !strings.Contains(desc, want) {
			t.Fatalf("Describe() = %q, missing %q", desc, want)
		}
	}
}

func TestChannelUnreadNamesOnlyTheEndsHoldingBytes(t *testing.T) {
	// A consumed frame leaves nothing behind, so Unread must be empty on a healthy channel and must
	// name exactly the stranded end when one exists. This is the property the delivery question
	// hinges on, which is why it is a type method rather than a line in a probe script.
	c := NamedChannel{Name: "mojo.1.2.3", Ends: []ChannelEnd{
		{PID: 7, Server: true, Avail: 0},
		{PID: 9, Avail: 112},
	}}
	got := c.Unread()
	if len(got) != 1 || got[0].PID != 9 || got[0].Avail != 112 {
		t.Fatalf("Unread() = %+v, want the single client end holding 112 bytes", got)
	}
	empty := NamedChannel{Name: "mojo.4.5.6", Ends: []ChannelEnd{{PID: 4}, {PID: 5}}}
	if got := empty.Unread(); len(got) != 0 {
		t.Fatalf("Unread() on a drained channel = %+v, want none", got)
	}
}

func TestChannelSingleInstanceSeparatesAReusedName(t *testing.T) {
	// A matching name does not prove a matching object: Windows creates further instances of a name
	// unless the first set FILE_FLAG_FIRST_PIPE_INSTANCE. CurInstances is what tells them apart, and
	// a channel where every end reports one instance cannot be hiding a second object behind the
	// name - which is precisely the explanation this method exists to retire.
	one := NamedChannel{Name: "mojo.1.2.3", Ends: []ChannelEnd{{Instances: 1}, {Instances: 1}}}
	if !one.SingleInstance() {
		t.Fatal("SingleInstance() = false for two ends of one instance")
	}
	shared := NamedChannel{Name: "mojo.1.2.3", Ends: []ChannelEnd{{Instances: 2}, {Instances: 2}}}
	if shared.SingleInstance() {
		t.Fatal("SingleInstance() = true for a name serving two instances")
	}
	if (NamedChannel{Name: "mojo.empty"}).SingleInstance() {
		t.Fatal("SingleInstance() = true for a channel with no ends")
	}
}

func TestPipeAvailableSeesQueuedBytesAndHidesThemBehindARead(t *testing.T) {
	// Availability is the only field that can answer "was the frame delivered" without consuming
	// it, so it needs to be shown sensitive before any zero on it is read as a fact. Two halves:
	// writing bytes raises it, and posting a read on the same end drops it back to zero because
	// the bytes have moved into that read's buffer. The second half is why a zero means "nothing
	// is queued that no read has already taken" and never "nothing was sent" - which matters
	// because the shim keeps a pending read on the applet channel at all times.
	server, client := newNamedPipePairSuffix(t, "-avail")
	defer windows.CloseHandle(server)
	defer windows.CloseHandle(client)

	if got, ok := pipeAvailable(server); !ok || got != 0 {
		t.Fatalf("pipeAvailable before any write = (%d, %v), want (0, true)", got, ok)
	}
	payload := []byte("0123456789abcdefghij")
	var n uint32
	if err := windows.WriteFile(client, payload, &n, nil); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if int(n) != len(payload) {
		t.Fatalf("WriteFile wrote %d of %d", n, len(payload))
	}
	if got, ok := pipeAvailable(server); !ok || int(got) != len(payload) {
		t.Fatalf("pipeAvailable after writing %d bytes = (%d, %v), want (%d, true)",
			len(payload), got, ok, len(payload))
	}

	buf := make([]byte, len(payload))
	var read uint32
	if err := windows.ReadFile(server, buf, &read, nil); err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if int(read) != len(payload) {
		t.Fatalf("ReadFile read %d of %d", read, len(payload))
	}
	if got, ok := pipeAvailable(server); !ok || got != 0 {
		t.Fatalf("pipeAvailable after consuming = (%d, %v), want (0, true)", got, ok)
	}
}

func TestChannelScanNoteKeepsThePrefixCorrection(t *testing.T) {
	// The note is the only place that records why a name alone is not enough, and it also has to keep
	// the correction: the claim that this channel was an in-process pair came from comparing a device
	// path against a bare name, and that wrong reading survived a full round. The two later
	// withdrawals have to stay for the same reason - each was published before it was checked.
	for _, want := range []string{
		"different processes",
		"prefix is stripped",
		"server end in the host and a client end in the browser",
		"identical names",
		// Withdrawal one: a zero-length read is an overlapped read at submission, not a blind one.
		"an overlapped read leaves its information length at zero",
		// Withdrawal two: instance counts answer the same-name question directly.
		"cur=1 max=1 means one pipe object",
		// What actually decides it.
		"avail=0 on both ends",
		"consumed rather than stranded",
		// Withdrawal three: PeekNamedPipe never measured the channel. It answers
		// ERROR_NOT_SUPPORTED on an overlapped handle, so "pending=0 on both ends" was 50 on
		// both ends, and the availability field needs its own self-test to mean anything.
		"ERROR_NOT_SUPPORTED (50)",
		"NtQueryInformationFile with ",
		"0 -> 30",
		"nothing is ",
		"queued that no read has already taken",
		// And the boundary: consuming the frame to settle it kills the process, in-process and
		// from a helper process alike, because cancel is per file object.
		"cancel is per file object",
		"DuplicateHandle",
		"0xC0000005",
		"a reader owned by the same mojo core",
	} {
		if !strings.Contains(ChannelScanNote, want) {
			t.Fatalf("ChannelScanNote is missing %q", want)
		}
	}
	for _, unwanted := range []string{
		"both ends of the pipe the launch frame lands on",
		"unreadable by the browser",
	} {
		if strings.Contains(ChannelScanNote, unwanted) {
			t.Fatalf("ChannelScanNote still claims %q", unwanted)
		}
	}
}
