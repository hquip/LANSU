package wxhost

import "fmt"

// ChannelEnd is one process's grip on a named channel. Server distinguishes the end that accepts
// connections from the end that joins them, which is the only reliable way to tell "the host made
// this channel" from "the host joined a channel someone else made".
type ChannelEnd struct {
	PID    uint32 `json:"pid"`
	Handle uint64 `json:"handle"`
	Server bool   `json:"server"`
	Avail  uint32 `json:"avail"`
	// Instances and MaxInstances come from the same FILE_PIPE_LOCAL_INFORMATION read as Avail.
	// They are what rules out the last non-mysterious explanation for a frame that nobody seems to
	// receive: that the two ends belong to different pipe objects that merely share a name. Windows
	// allows several instances of one pipe name unless FILE_FLAG_FIRST_PIPE_INSTANCE is set, so a
	// name really is not an identity - but CurInstances == 1 on both ends says there was only ever
	// one object, so nothing was hidden by the name.
	Instances    uint32 `json:"instances"`
	MaxInstances uint32 `json:"max_instances"`
	// State is the NamedPipeState word: 3 is connected, 4 is listening.
	State uint32 `json:"state"`
	// ObjectID is the file object's IndexNumber, so two ends that share it are two grips on one pipe
	// rather than two pipes that happen to share a name. It is the only field here that identifies the
	// object: names repeat, and every pipe on a machine reports the same instance counts.
	ObjectID int64 `json:"object_id"`
}

// NamedChannel is one named pipe and every end of it that we could see.
type NamedChannel struct {
	Name string       `json:"name"`
	Ends []ChannelEnd `json:"ends"`
	// CrossProcess is set when the ends belong to more than one process. An in-process pair is what
	// CreateMessagePipe builds, and a frame written to one of those can never be read by anyone else
	// no matter how correct the reader is - which is exactly the trap this type exists to expose.
	CrossProcess bool `json:"cross_process"`
}

// Describe renders the ends the way a scan log needs them.
func (c NamedChannel) Describe() string {
	out := c.Name
	for _, e := range c.Ends {
		side := "client"
		if e.Server {
			side = "server"
		}
		out += fmt.Sprintf(" %s(pid=%d h=0x%x avail=%d cur=%d max=%d state=%d obj=%d)",
			side, e.PID, e.Handle, e.Avail, e.Instances, e.MaxInstances, e.State, e.ObjectID)
	}
	if c.CrossProcess {
		out += " cross-process"
	}
	return out
}

// Unread reports the ends that still hold bytes nobody took. A frame that was delivered and consumed
// leaves this empty within one sampling interval; a frame stuck in a queue does not.
func (c NamedChannel) Unread() []ChannelEnd {
	var out []ChannelEnd
	for _, e := range c.Ends {
		if e.Avail > 0 {
			out = append(out, e)
		}
	}
	return out
}

// SingleInstance reports whether both ends belong to the same pipe object. Windows will create
// further instances of a name unless the first one set FILE_FLAG_FIRST_PIPE_INSTANCE, so a matching
// name does not prove a matching object; taken together the ends answer it, because every end of a
// single object reports the same instance count of one.
func (c NamedChannel) SingleInstance() bool {
	if len(c.Ends) == 0 {
		return false
	}
	for _, e := range c.Ends {
		if e.Instances != 1 {
			return false
		}
	}
	return true
}

// ChannelScanNote records why this scan exists and what it settled.
//
// The question it was built for was "did the parent read the launch frame", and every earlier answer
// sampled ReadDataAvailable on a pipe found by name. Measuring it properly needs the two ends, because
// a frame is only delivered to one of them: enumerating every named-pipe handle a host process owns
// shows the ends as server(pid=host) plus whatever holds the client end, and only a channel whose ends
// sit in two processes can carry a frame between them.
//
// One reading of that scan was wrong and is worth recording so it is not repeated. A run that printed
// the host's own write target next to the name the reader attached to appeared to show two different
// pipes, which was taken to mean the frame landed on an in-process CreateMessagePipe pair no browser
// could reach. The two strings were in fact the same pipe: one carried the full
// \Device\NamedPipe\LOCAL\ prefix and the other did not, so comparing them without stripping the
// prefix reported a mismatch on identical names. The ends are host server and browser client, the
// browser does receive the launch frame, and what remains unexplained is why it then goes quiet.
//
// Two further readings did not survive measurement, and both are recorded because each was published
// before it was checked.
//
// First: counting NtReadFile/NtWriteFile per pipe showed the browser writing on the launch pipe
// (reads=8 writes=19, including five 112-byte frames at the instant launch returns) while every read
// there reported information length zero, which looked like "read it and saw nothing". It is not.
// NtReadFile on an overlapped handle returns STATUS_PENDING and leaves Information at zero until the
// completion is dequeued, so a zero length there is what a healthy overlapped read looks like.
//
// Second: the surviving explanation was that the host's server end and the browser's client end were
// different instances of one name. CurInstances settles that, and both ends report 1.
//
// What does settle delivery is queue depth. Polling ReadDataAvailable at 20ms on both ends finds
// avail=0 on both by the first sample after launch, and a whole-tree sweep right afterwards finds no
// end anywhere holding unread bytes. The frame was consumed; the host never reads its own server end,
// so the consumer is the browser.
const ChannelScanNote = "a named channel can only carry a frame between processes when its ends sit in " +
	"different processes, which is why each end keeps its owner and the channel keeps CrossProcess: a " +
	"name alone does not tell an in-process pair from a cross-process channel. The launch frame's " +
	"channel is cross-process - a server end in the host and a client end in the browser - after the " +
	"\\Device\\NamedPipe\\LOCAL\\ prefix is stripped from both names; comparing a full device path " +
	"against a bare name reports a mismatch on identical names and is what once made this scan look " +
	"like it described an in-process pair. Two later readings withdrew in the same way. Per-pipe " +
	"NtReadFile/NtWriteFile counting is not a delivery test: an overlapped read leaves its information " +
	"length at zero until the completion is dequeued, so reads=8 writes=19 with zero-length reads is a " +
	"healthy channel, not a blind one. And a name is still not an identity, but CurInstances answers " +
	"that question directly: both ends reporting cur=1 max=1 means one pipe object, so no same-named " +
	"second object hid the bytes. Delivery is decided by queue depth instead - avail=0 on both ends by " +
	"the first sample after launch, and no end in the tree holding unread bytes - which makes the frame " +
	"consumed rather than stranded." +
	"CurInstances does not answer the identity question either, and that correction is why the scan now " +
	"groups by object id. Every pipe on this machine reports cur=1 max=1 - unrelated pipes included - so " +
	"an instance count is a property of how the pipe was created, not a shared fact about two ends. " +
	"Grouping by it collapses a whole process tree into two rows and cannot say whether one object has " +
	"two grips or each of two objects has one. FILE_INTERNAL_INFORMATION (class 6) returns the file " +
	"object's IndexNumber, which two handles naming one object share and no other pair does, so that is " +
	"the key. Measured that way the shipped tree holds forty-two pipes of which exactly one is shared " +
	"(server end in Weixin.exe, client end in its browser) and this host's tree holds seven of which " +
	"exactly one is shared (server end here, client end in our browser): the topologies match. What does " +
	"not match is the direction the frames take. Watching the shared pipe's server end with PeekNamedPipe " +
	"at the instant the host issues its create-webview command reports pending=0, the same reading it " +
	"gives before the launch, so the command is not arriving on the channel that does cross the boundary: " +
	"the browser writes its protocol into a pipe it holds at both ends. GetNamedPipeClientProcessId and " +
	"GetNamedPipeServerProcessId both reporting one pid is consistent with that and is not by itself " +
	"evidence either way - a server end opened by the parent and duplicated into the child keeps the " +
	"creator as its reported process, so the getters cannot separate the two cases. Peeking both ends " +
	"of the shared pipe during a run is what closes the question: server end and client end both report " +
	"zero pending at the instant the create-webview command is issued and again twelve seconds later, so " +
	"the shared channel is idle in both directions and carries none of this host's applet traffic. In " +
	"the shipped tree the same pipe carries the launch request parent to child, which is why its client " +
	"end reports 112 readable bytes eighteen milliseconds after launch returns. The topology we build is " +
	"right and the pipe we build it on is never used." +
	"That last sentence was wrong and the correction matters, because it pointed the work at the wrong " +
	"object. Grouping by IndexNumber established only that the topologies match; it never established " +
	"which pipe the browser writes its protocol into. Resolving the handle a read or write actually used " +
	"- inside the target process, on the live handle, because a handle value is recycled the moment the " +
	"call returns - and then walking the system handle table for every other holder of the same object " +
	"gives a different picture: every pipe the browser reads or writes has two owners. One is always this " +
	"browser; the others are its own network and gpu utilities for the two internal channels, and the " +
	"harness itself for the channel that carries the applet protocol. The browser is therefore not " +
	"talking to a pipe it holds at both ends, and no frame is being lost to a loopback. The wrong reading " +
	"was self-consistent, which is why it survived: the pid getters report the creator of the server end " +
	"for a duplicated handle, so they cannot separate 'parent created, child duplicated' from 'one " +
	"process holds both', and an idle PeekNamedPipe on the shared channel says only that the host's own " +
	"command had not arrived, not that the browser's traffic went elsewhere." +
	"PeekNamedPipe never measured that channel at all, and the way it failed is worth keeping. On a pipe " +
	"handle opened for overlapped I/O it answers ERROR_NOT_SUPPORTED (50) and leaves every output " +
	"parameter untouched, so 'pending=0 on both ends' was fifty on both ends. NtQueryInformationFile with " +
	"FILE_PIPE_LOCAL_INFORMATION reports ReadDataAvailable instead and works on such a handle; a self-test " +
	"that writes thirty bytes into a pipe of its own shows it go 0 -> 30, so the field is live. The same " +
	"self-test also bounds what the reading means: arm one overlapped read on the same end and availability " +
	"returns to zero while the bytes sit completed in that read's buffer. A zero therefore says 'nothing is " +
	"queued that no read has already taken', never 'nothing was sent', and on the applet channel the shim " +
	"itself keeps a pending read posted, so the queue is expected to read empty whether or not a frame " +
	"arrived. Consuming the frame to settle it is what has to be avoided: cancel is per file object, so " +
	"cancelling a competing read tears down the shim's read on the same handle as well, and every run that " +
	"tried - in-process, and again from a separate process that adopted the handle with DuplicateHandle - " +
	"died with 0xC0000005 immediately after the manager task body returned while either the reader or the " +
	"body alone ran to completion. The honest instrument is a reader owned by the same mojo core that owns " +
	"the pending read, not a second reader bolted onto its pipe."
