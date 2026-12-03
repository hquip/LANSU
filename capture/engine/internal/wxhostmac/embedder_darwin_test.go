//go:build darwin && cgo

package wxhostmac

import "testing"

func TestEmbedderHandshake(t *testing.T) {
	yes, no := true, false
	connect := EmbedderEvent{Callback: "OnRemoteConnect", Connected: &yes}
	launch := EmbedderEvent{Callback: "OnRemoteProcessLaunched"}
	for _, tc := range []struct {
		name                string
		events              []EmbedderEvent
		established, failed bool
	}{
		{name: "no callbacks"},
		{name: "connect alone", events: []EmbedderEvent{connect}},
		{name: "launch and connect", events: []EmbedderEvent{launch, connect}, established: true},
		{name: "pre-launch connect is not a handshake", events: []EmbedderEvent{connect, launch}},
		{name: "incoming request after launch", events: []EmbedderEvent{connect, launch, {Callback: "ReadOnPush"}}, established: true},
		{name: "connect then launch failure", events: []EmbedderEvent{connect, {Callback: "OnRemoteProcessLaunchFailed"}}, failed: true},
		{name: "connect then disconnect", events: []EmbedderEvent{launch, connect, {Callback: "OnRemoteDisConnect"}}, failed: true},
		{name: "negative connect", events: []EmbedderEvent{launch, {Callback: "OnRemoteConnect", Connected: &no}}, failed: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			established, failed := embedderHandshake(tc.events)
			if established != tc.established || failed != tc.failed {
				t.Fatalf("established=%v failed=%v", established, failed)
			}
		})
	}
}
