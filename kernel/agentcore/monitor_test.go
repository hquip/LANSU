package agentcore

import (
	"testing"
)

func TestBackgroundNotificationsAreOwnerScopedAndConsumedOnce(t *testing.T) {
	shellSessions.mu.Lock()
	prior := shellSessions.notices
	shellSessions.notices = []completionNotice{{Owner: "owner-a", Text: "a completed"}, {Owner: "owner-b", Text: "b completed"}}
	shellSessions.mu.Unlock()
	defer func() { shellSessions.mu.Lock(); shellSessions.notices = prior; shellSessions.mu.Unlock() }()
	if notices := drainShellNotices("owner-a"); len(notices) != 1 || notices[0] != "a completed" {
		t.Fatal(notices)
	}
	if len(drainShellNotices("owner-a")) != 0 {
		t.Fatal("completion delivered twice")
	}
	if len(drainShellNotices("owner-b")) != 1 {
		t.Fatal("another owner lost its notice")
	}
}
