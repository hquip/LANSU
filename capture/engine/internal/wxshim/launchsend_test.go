package wxshim

import (
	"strings"
	"testing"
)

func TestLaunchSendArgumentsArePinned(t *testing.T) {
	if LaunchSendOffset != 0x1035C0 {
		t.Fatalf("LaunchSendOffset = %#x, want 0x1035c0", LaunchSendOffset)
	}
	if LaunchStandaloneSendOffset != 0x35DA0F {
		t.Fatalf("LaunchStandaloneSendOffset = %#x, want 0x35da0f", LaunchStandaloneSendOffset)
	}
	if LaunchSendHolderVTableOffset != 0x4DEFB0 {
		t.Fatalf("LaunchSendHolderVTableOffset = %#x, want 0x4defb0", LaunchSendHolderVTableOffset)
	}
}

// The two guards are what makes LaunchAppletStandalone's contract readable: a
// bound holder short-circuits the bind, and when both fields are empty it
// refuses with "remote is invalid" instead of sending anything.
func TestLaunchStandaloneGuardsPrecedeTheSend(t *testing.T) {
	if !(LaunchStandaloneOffset < LaunchStandaloneOpenGuardOffset &&
		LaunchStandaloneOpenGuardOffset < LaunchStandaloneRemoteGuardOffset &&
		LaunchStandaloneRemoteGuardOffset < LaunchStandaloneBindOffset &&
		LaunchStandaloneBindOffset < LaunchStandaloneSendOffset) {
		t.Fatalf("guard order is wrong: %#x %#x %#x %#x %#x",
			LaunchStandaloneOffset, LaunchStandaloneOpenGuardOffset,
			LaunchStandaloneRemoteGuardOffset, LaunchStandaloneBindOffset,
			LaunchStandaloneSendOffset)
	}
}

// The send stops at its own epilogue. The reply dispatch is a separate function
// that only runs later, when the response comes back, so keeping the offsets in
// this shape makes it impossible to attribute that dispatch to the send again.
func TestLaunchSendStopsBeforeTheReplyDispatch(t *testing.T) {
	if !(LaunchSendOffset < LaunchSendDispatchCallOffset &&
		LaunchSendDispatchCallOffset < LaunchSendReturnOffset) {
		t.Fatalf("send body is out of order: %#x %#x %#x",
			LaunchSendOffset, LaunchSendDispatchCallOffset, LaunchSendReturnOffset)
	}
	if !(LaunchSendReturnOffset < LaunchReplyDispatchOffset &&
		LaunchReplyDispatchOffset < LaunchReplyTargetLoadOffset &&
		LaunchReplyTargetLoadOffset < LaunchReplyCfgCallOffset) {
		t.Fatalf("reply side is out of order: %#x %#x %#x %#x",
			LaunchSendReturnOffset, LaunchReplyDispatchOffset,
			LaunchReplyTargetLoadOffset, LaunchReplyCfgCallOffset)
	}
}

// The holder's +8 carries the callback into the reply side, and the reply side
// reads +8 of that callback as the invoke thunk. Both fields being 0x8 is what
// makes a mojo remote unusable in this slot: it has nothing at +8 to dispatch to.
func TestLaunchReplyLoadsTheCallbackThunk(t *testing.T) {
	if LaunchSendHolderRemoteField != LaunchReplyCallbackSlot {
		t.Fatalf("holder field %#x and reply slot %#x disagree",
			LaunchSendHolderRemoteField, LaunchReplyCallbackSlot)
	}
	if LaunchReplyCallbackSlot != LaunchReplyTargetField {
		t.Fatalf("callback slot %#x and target field %#x disagree",
			LaunchReplyCallbackSlot, LaunchReplyTargetField)
	}
	if AppletHostRemoteField == LaunchReplyTargetField {
		t.Fatalf("the bound remote field cannot double as the reply target")
	}
}

func TestLaunchSendNoteNamesTheNullOptionsTrap(t *testing.T) {
	want := []string{"0x1035C0", "0x35D9A0", "0x2415B0", "0xFDD40", "0xFDD6A",
		"rcx=0", "empty fbstring", "base::OnceCallback", "0x103722", "0x203090",
		"0x103797", "0x103830", "0x103925", "0x103933", "0x4DEFB0",
		"[holder+8]", "host+0x28", "[remote+0x08]", "ret=0x1",
		// The SPLICE experiment and why it is fatal rather than merely wrong. Losing this invites
		// swapping the receiver again and reading the silent native death as a mystery.
		"it reads the receiver from [host+0x48 + 8]",
		"svc38+0x88",
		"add rcx,0x1d0; call 0x24D920",
		"lock at +0x1D0",
		"recorded thread id at +0x1E0",
		"died inside ",
		"no FAULT line to show for it"}
	for _, w := range want {
		if !strings.Contains(LaunchSendNote, w) {
			t.Fatalf("LaunchSendNote is missing %q", w)
		}
	}
	for _, bad := range []string{"five arguments", "the shim is broken",
		"dispatch target is host+0x28", "the send then dispatches"} {
		if strings.Contains(LaunchSendNote, bad) {
			t.Fatalf("LaunchSendNote still claims %q", bad)
		}
	}
}
