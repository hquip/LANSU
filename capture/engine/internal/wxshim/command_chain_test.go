package wxshim

import (
	"strings"
	"testing"
)

// The slot 19 trigger chain is the thing that makes "send slot 19 then slot 29" a real plan instead
// of a guess, so its three anchors must not drift apart.
func TestCreateWebviewChainIsPinned(t *testing.T) {
	if CommandCreateWebviewOffset != 0x105220 {
		t.Fatalf("slot 19 sender = 0x%x", uint32(CommandCreateWebviewOffset))
	}
	if CommandCreateWebviewAfterLaunchOffset != 0x368E10 {
		t.Fatalf("after-launch caller = 0x%x", uint32(CommandCreateWebviewAfterLaunchOffset))
	}
	if CommandCreateWebviewOnIOTOffset != 0x229770 {
		t.Fatalf("IOT caller = 0x%x", uint32(CommandCreateWebviewOnIOTOffset))
	}
	if CommandCreateWebviewCallerAOffset != 0x368B70 {
		t.Fatalf("caller A = 0x%x", uint32(CommandCreateWebviewCallerAOffset))
	}
	if CommandCreateWebviewCallerBOffset != 0x369C70 {
		t.Fatalf("caller B = 0x%x", uint32(CommandCreateWebviewCallerBOffset))
	}
}

// The two callers are distinct addresses inside the image and neither is the sender itself.
func TestCreateWebviewCallersAreDistinct(t *testing.T) {
	seen := map[uint32]string{}
	for name, off := range map[string]uint32{
		"sender":      CommandCreateWebviewOffset,
		"callerA":     CommandCreateWebviewCallerAOffset,
		"callerB":     CommandCreateWebviewCallerBOffset,
		"afterLaunch": CommandCreateWebviewAfterLaunchOffset,
		"createOnIOT": CommandCreateWebviewOnIOTOffset,
		"stackCookie": CommandStackCookieTrap,
	} {
		if prev, ok := seen[off]; ok {
			t.Fatalf("%s and %s share offset 0x%x", name, prev, off)
		}
		seen[off] = name
	}
}

// A short argument list does not fail a logic branch: it trips the callee's stack cookie, so the
// recorded trap address is the only observable symptom. Keep that constant honest.
func TestStackCookieTrapIsNotTheSender(t *testing.T) {
	if CommandStackCookieTrap == CommandCreateWebviewOffset {
		t.Fatal("trap and sender must differ")
	}
	if CommandCreateWebviewStackArgs < 8 {
		t.Fatalf("slot 19 reads at least three stack arguments past its own frame, got %d",
			CommandCreateWebviewStackArgs)
	}
}

func TestCreateWebviewChainIsInImage(t *testing.T) {
	const textStart, textEnd = 0x1000, 0x5DA000
	for name, off := range map[string]uint32{
		"sender":      CommandCreateWebviewOffset,
		"callerA":     CommandCreateWebviewCallerAOffset,
		"callerB":     CommandCreateWebviewCallerBOffset,
		"afterLaunch": CommandCreateWebviewAfterLaunchOffset,
		"createOnIOT": CommandCreateWebviewOnIOTOffset,
		"stackCookie": CommandStackCookieTrap,
	} {
		if off < textStart || off >= textEnd {
			t.Fatalf("%s = 0x%x outside .text", name, off)
		}
	}
}

func TestCommandChannelNoteKeepsTheTriggerChain(t *testing.T) {
	for _, want := range []string{
		"0x368E10", "AfterProcessLaunched", "0x229770", "CreateWebViewOnIOT",
		"webview_manager_proxy.cc", "0xFD489", "__security_check_cookie", "0x218",
	} {
		if !strings.Contains(CommandChannelNote, want) {
			t.Fatalf("CommandChannelNote no longer mentions %q", want)
		}
	}
}
