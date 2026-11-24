package wxshim

import (
	"strings"
	"testing"

	"lansu/captureengine/internal/wxhost"
)

// TestSplitEndsRejectsTheInProcessPair is the guard this whole file exists for.
// A CreateMessagePipe pair has both ends in the host, and every naive reader has
// picked it up at least once because its name looks exactly right.
func TestSplitEndsRejectsTheInProcessPair(t *testing.T) {
	c := wxhost.NamedChannel{
		Name: "mojo.100.200.300",
		Ends: []wxhost.ChannelEnd{
			{PID: 100, Handle: 0x3fc, Server: true, Avail: 112},
			{PID: 100, Handle: 0x3bc, Avail: 112},
		},
	}
	if _, ok := splitEnds(c, 100); ok {
		t.Fatal("splitEnds accepted a pair whose ends are both in the host")
	}
}

// TestSplitEndsAcceptsAHostServerAndAForeignClient is the accepted shape: the
// parent reads the server end and the browser owns the client end.
func TestSplitEndsAcceptsAHostServerAndAForeignClient(t *testing.T) {
	c := wxhost.NamedChannel{
		Name: "mojo.100.200.300",
		Ends: []wxhost.ChannelEnd{
			{PID: 100, Handle: 0x2f8, Server: true},
			{PID: 555, Handle: 0x31c},
		},
		CrossProcess: true,
	}
	got, ok := splitEnds(c, 100)
	if !ok {
		t.Fatal("splitEnds rejected the shape a launch actually produces")
	}
	if got.Server.Handle != 0x2f8 || got.Server.PID != 100 {
		t.Fatalf("server end = %+v, want the host's 0x2f8", got.Server)
	}
	if got.Client.Handle != 0x31c || got.Client.PID != 555 {
		t.Fatalf("client end = %+v, want the browser's 0x31c", got.Client)
	}
}

// TestSplitEndsRequiresTheServerToBeTheHost pins the direction. If the host held
// the client end this side would have to write bytes to start the conversation,
// and reading here would consume its own frames.
func TestSplitEndsRequiresTheServerToBeTheHost(t *testing.T) {
	c := wxhost.NamedChannel{
		Name: "mojo.100.200.300",
		Ends: []wxhost.ChannelEnd{
			{PID: 555, Handle: 0x2f8, Server: true},
			{PID: 100, Handle: 0x31c},
		},
	}
	if _, ok := splitEnds(c, 100); ok {
		t.Fatal("splitEnds accepted a channel whose server end belongs to the browser")
	}
}

// TestSplitEndsRejectsASingleEndedChannel covers the half-closed case: a pipe
// whose peer has already gone reports one end and looks like a valid target
// until one tries to answer on it.
func TestSplitEndsRejectsASingleEndedChannel(t *testing.T) {
	c := wxhost.NamedChannel{
		Name: "mojo.100.200.300",
		Ends: []wxhost.ChannelEnd{{PID: 100, Handle: 0x2f8, Server: true}},
	}
	if _, ok := splitEnds(c, 100); ok {
		t.Fatal("splitEnds accepted a channel with only the host's end present")
	}
}

// TestSplitEndsRejectsTwoServerEnds keeps the guess out: several pipe instances
// under one name mean picking one would be arbitrary.
func TestSplitEndsRejectsTwoServerEnds(t *testing.T) {
	c := wxhost.NamedChannel{
		Name: "mojo.100.200.300",
		Ends: []wxhost.ChannelEnd{
			{PID: 100, Handle: 0x2f8, Server: true},
			{PID: 100, Handle: 0x2fc, Server: true},
			{PID: 555, Handle: 0x31c},
		},
	}
	if _, ok := splitEnds(c, 100); ok {
		t.Fatal("splitEnds accepted a channel with two server ends, which is ambiguous")
	}
}

// TestParentTargetDescribeNamesBothPeers keeps the log format load-bearing: the
// value of this descriptor is that a mismatch between the two pids is visible at
// a glance rather than inferred from a hex dump.
func TestParentTargetDescribeNamesBothPeers(t *testing.T) {
	tgt := ParentTarget{
		Channel: wxhost.NamedChannel{Name: "mojo.100.200.300"},
		Server:  wxhost.ChannelEnd{PID: 100, Handle: 0x2f8, Avail: 112},
		Client:  wxhost.ChannelEnd{PID: 555, Handle: 0x31c},
	}
	desc := tgt.Describe()
	for _, want := range []string{"mojo.100.200.300", "server(pid=100 h=0x2f8 avail=112)", "client(pid=555 h=0x31c)"} {
		if !strings.Contains(desc, want) {
			t.Fatalf("Describe() = %q, missing %q", desc, want)
		}
	}
}

// TestNoCrossProcessChannelIsDistinct keeps the two failure modes separable. An
// empty tree means bring-up has not run; a tree with no split channel means it
// has, and the reader must not attach to the host's private pair.
func TestNoCrossProcessChannelIsDistinct(t *testing.T) {
	if ErrNoCrossProcessChannel == nil {
		t.Fatal("ErrNoCrossProcessChannel must be a real error so callers can test for it")
	}
	if strings.Contains(ErrNoCrossProcessChannel.Error(), "not established") {
		t.Fatal("the cross-process error must not be mistaken for ErrNoParentChannel")
	}
	if ErrNoCrossProcessChannel.Error() == ErrNoParentChannel.Error() {
		t.Fatal("the two absences mean different things and must read differently")
	}
}

// TestFindParentChannelWithoutATreeIsExplicit makes sure a pid that owns nothing
// reports the absence instead of returning a zero target that a caller would
// then try to read from handle 0.
func TestFindParentChannelWithoutATreeIsExplicit(t *testing.T) {
	// 0 is not a live pid, so the scan finds no channels at all.
	tgt, err := FindParentChannel(0)
	if err == nil {
		t.Fatalf("FindParentChannel(0) = %+v, want an error", tgt)
	}
	if !strings.Contains(err.Error(), "different processes") {
		t.Fatalf("error = %v, want it to name the cross-process condition", err)
	}
}
