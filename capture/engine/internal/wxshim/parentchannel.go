package wxshim

import (
	"errors"
	"fmt"
	"time"

	"lansu/captureengine/internal/wxhost"
)

// ErrNoCrossProcessChannel reports that no named pipe in the host's process tree
// has its ends split across processes.
//
// It is a distinct error rather than an empty result because the two states call
// for opposite actions: an empty list means the tree has not reached the point
// where the browser inherits a channel, while a split-less tree means it has, but
// every apparent channel in it is a pair of handles the host opened for itself.
// Conflating them is how earlier rounds concluded "the frame is delivered" while
// reading a pipe the browser could not see.
var ErrNoCrossProcessChannel = errors.New("wxshim: no named pipe in the host tree has its ends in different processes")

// ParentTarget is a channel a parent-side reader can attach to: a server end the
// host owns and, independently, a client end another process owns.
type ParentTarget struct {
	// Channel is the joined view, kept so a caller can report both ends.
	Channel wxhost.NamedChannel
	// Server is the host-owned end. A parent reads from the server side because
	// the browser writes to the client side; reading the client end would consume
	// the very frames this side is supposed to answer.
	Server wxhost.ChannelEnd
	// Client is the other process's end, recorded so a caller can name the peer.
	Client wxhost.ChannelEnd
}

// Describe renders one target for logs and MCP output.
func (t ParentTarget) Describe() string {
	return fmt.Sprintf("%s server(pid=%d h=0x%x avail=%d) client(pid=%d h=0x%x)",
		t.Channel.Name, t.Server.PID, t.Server.Handle, t.Server.Avail, t.Client.PID, t.Client.Handle)
}

// FindParentChannel locates the channel a parent-side reader should attach to.
//
// hostPID must be the process that inherited the browser's platform handle -
// in a self-hosted tree that is our own process, because the shim runs inside
// it. The scan covers hostPID and its direct children, which is where a browser
// appears.
//
// Two ends are required: exactly one server end owned by hostPID and at least one
// client end owned by somebody else. A channel with both ends in hostPID is the
// host's private CreateMessagePipe pair and is rejected; that rejection is the
// whole reason this function exists rather than a name lookup.
func FindParentChannel(hostPID uint32) (ParentTarget, error) {
	channels, err := wxhost.ChannelsForPID(hostPID)
	if err != nil {
		return ParentTarget{}, err
	}
	if len(channels) == 0 {
		return ParentTarget{}, ErrNoCrossProcessChannel
	}
	// Prefer a channel that has bytes waiting. A split channel with nothing in it
	// is usually a child-to-child pipe (browser to network service) that will
	// never carry an applet frame, and picking the first split channel blindly
	// would attach the parent reader to the wrong conversation.
	var fallback *ParentTarget
	for _, c := range channels {
		target, ok := splitEnds(c, hostPID)
		if !ok {
			continue
		}
		if target.Server.Avail > 0 {
			return target, nil
		}
		if fallback == nil {
			copied := target
			fallback = &copied
		}
	}
	if fallback != nil {
		return *fallback, nil
	}
	return ParentTarget{}, ErrNoCrossProcessChannel
}

// splitEnds reports the host server end and the foreign client end of one
// channel, and refuses anything that is not exactly that shape.
func splitEnds(c wxhost.NamedChannel, hostPID uint32) (ParentTarget, bool) {
	var servers, clients []wxhost.ChannelEnd
	for _, e := range c.Ends {
		if e.Server {
			servers = append(servers, e)
			continue
		}
		clients = append(clients, e)
	}
	if len(servers) != 1 || servers[0].PID != hostPID {
		// Zero servers means the browser holds the server side, which is not a
		// shape this protocol uses; more than one means the pipe has several
		// instances and picking one would be a guess.
		return ParentTarget{}, false
	}
	for _, e := range clients {
		if e.PID != hostPID {
			return ParentTarget{Channel: c, Server: servers[0], Client: e}, true
		}
	}
	return ParentTarget{}, false
}

// WaitParentChannel polls FindParentChannel until a target appears or the
// deadline passes.
//
// Polling is unavoidable here: the browser is spawned by the shim during
// bring-up, so the channel does not exist until several seconds after the host
// starts, and browser generations turn over roughly every five seconds, which is
// shorter than any single full handle-table walk on a busy machine.
func WaitParentChannel(hostPID uint32, timeout time.Duration) (ParentTarget, error) {
	deadline := time.Now().Add(timeout)
	var last error = ErrNoCrossProcessChannel
	for {
		target, err := FindParentChannel(hostPID)
		if err == nil {
			return target, nil
		}
		last = err
		if time.Now().After(deadline) {
			return ParentTarget{}, last
		}
		time.Sleep(150 * time.Millisecond)
	}
}
