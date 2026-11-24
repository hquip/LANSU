package wxshim

import (
	"fmt"
	"strings"
	"testing"
)

func TestBrowserSideOffsetsAreDistinct(t *testing.T) {
	offsets := map[string]uint32{
		"MojoEmbedderInitOffset": MojoEmbedderInitOffset,
		"LoginGateOffset":        LoginGateOffset,
		"LoginGateDropOffset":    LoginGateDropOffset,
		"EncryptGateOffset":      EncryptGateOffset,
		"ShutdownILinkOffset":    ShutdownILinkOffset,
	}
	seen := map[uint32]string{}
	for name, off := range offsets {
		if prev, dup := seen[off]; dup {
			t.Fatalf("%s and %s share offset 0x%x", name, prev, off)
		}
		seen[off] = name
	}
}

// The gate is what decides whether a launch request is dropped, so the patch site has to sit inside
// it. A wrong constant here would silently patch unrelated code.
func TestLoginGateDropLandsInsideTheGate(t *testing.T) {
	if LoginGateDropOffset <= LoginGateOffset {
		t.Fatalf("drop site 0x%x is not after the gate entry 0x%x",
			LoginGateDropOffset, LoginGateOffset)
	}
	if LoginGateDropOffset-LoginGateOffset > 0x200 {
		t.Fatalf("drop site 0x%x is too far from the gate entry 0x%x to be its login branch",
			LoginGateDropOffset, LoginGateOffset)
	}
}

func TestBrowserSideFlagsAreAdjacentBytes(t *testing.T) {
	if LoginFlagSecondary != LoginFlagPrimaryOffset+1 {
		t.Fatalf("flags are not adjacent: 0x%x then 0x%x",
			LoginFlagPrimaryOffset, LoginFlagSecondary)
	}
}

// 0xFFFF7001 is what the browser exits with, so it must not be mistaken for a crash code.
func TestBrowserExitCodeIsNotAnNTStatus(t *testing.T) {
	if BrowserExitAfterEmit&0xE0000000 != 0xE0000000 {
		t.Fatalf("0x%X would be read as an NTSTATUS severity code", BrowserExitAfterEmit)
	}
	if BrowserExitAfterEmit != 0xFFFF7001 {
		t.Fatalf("unexpected browser exit code 0x%X", BrowserExitAfterEmit)
	}
}

// The four login patches live in flue.dll, not in the shim, so they cannot be checked against the
// shim's image bounds. flue.dll's .text is 0xbc9cc00 bytes (VirtualSize 0xbc9cbe4, raw 0xbc9cc00),
// which is why mixing the two address spaces in one table was wrong - the shim's whole .text ends
// before 0x4E0000, and every one of these offsets is far past it.
func TestBrowserSideOffsetsAreInTheirImages(t *testing.T) {
	const shimTextLimit, flueTextLimit = uint32(0x4E0000), uint32(0xbc9cc00)
	for name, off := range map[string]uint32{
		"LoginGateOffset":     LoginGateOffset,
		"LoginGateDropOffset": LoginGateDropOffset,
		"EncryptGateOffset":   EncryptGateOffset,
		"ShutdownILinkOffset": ShutdownILinkOffset,
	} {
		if off >= flueTextLimit {
			t.Fatalf("%s=0x%x is outside flue.dll's image", name, off)
		}
	}
	if MojoEmbedderInitOffset >= shimTextLimit {
		t.Fatalf("MojoEmbedderInitOffset=0x%x is outside the shim image", MojoEmbedderInitOffset)
	}
}

func TestLoginOffsetsBelongToFlueNotTheShim(t *testing.T) {
	const shimTextLimit = uint32(0x4E0000)
	if LoginGateOffset < shimTextLimit {
		t.Fatalf("LoginGateOffset=0x%x is inside the shim's image, so it is not a flue offset",
			LoginGateOffset)
	}
}

func TestBrowserSideNoteNamesTheMeasurements(t *testing.T) {
	for _, want := range []string{
		"0x2235a0", "0x131", "0x132", "0xFFFF7001",
		"15.26s", "15.49s", "9.0s", "8.5s",
		"ILinkServiceHost", "EnsureILinkService",
	} {
		if !strings.Contains(BrowserSideNote, want) {
			t.Fatalf("note does not mention %q", want)
		}
	}
}

func TestBrowserSideNoteWarnsAboutAttachAndCounters(t *testing.T) {
	for _, want := range []string{"Two simultaneous Frida sessions", "read zero"} {
		if !strings.Contains(BrowserSideNote, want) {
			t.Fatalf("note does not warn about %q", want)
		}
	}
}

func TestBrowserExitCodeFormatsAsTheObservedValue(t *testing.T) {
	// The value came from GetExitCodeProcess as an unsigned long, so keep the formatting stable for
	// anyone comparing against a log line.
	if got := fmt.Sprintf("%d", uint32(BrowserExitAfterEmit)); got != "4294930433" {
		t.Fatalf("exit code formats as %s, expected 4294930433", got)
	}
}

// The crashpad tail has to be ordered the way the disassembly reads: the tail's first byte comes
// before the TerminateProcess call, which comes before the epilogue it falls into. A jump computed
// from these constants is only correct while that ordering holds.
func TestCrashpadTailOrderIsAsDisassembled(t *testing.T) {
	if !(CrashpadClientEntryOffset < CrashpadTerminateTailOffset) {
		t.Fatalf("client entry 0x%x is not before the terminating tail 0x%x",
			CrashpadClientEntryOffset, CrashpadTerminateTailOffset)
	}
	if !(CrashpadTerminateTailOffset < CrashpadSelfTerminateOffset) {
		t.Fatalf("tail 0x%x is not before the TerminateProcess call 0x%x",
			CrashpadTerminateTailOffset, CrashpadSelfTerminateOffset)
	}
	if !(CrashpadSelfTerminateOffset < CrashpadEpilogueOffset) {
		t.Fatalf("TerminateProcess call 0x%x is not before the epilogue 0x%x",
			CrashpadSelfTerminateOffset, CrashpadEpilogueOffset)
	}
	// The jump replaces the five-byte call at the tail's start, so the destination has to be within
	// the short span this recipe was measured over, not merely somewhere later in the image.
	if span := CrashpadEpilogueOffset - CrashpadTerminateTailOffset; span > 0x100 {
		t.Fatalf("epilogue is 0x%x bytes past the tail; the measured tail is ~0x21 bytes", span)
	}
}

// The self-terminate has to sit inside the function the tail belongs to, otherwise the epilogue
// constant points into unrelated code.
func TestCrashpadSelfTerminateLandsInsideTheClient(t *testing.T) {
	const clientSize = uint32(0x400)
	if CrashpadSelfTerminateOffset-CrashpadClientEntryOffset > clientSize {
		t.Fatalf("TerminateProcess call is 0x%x bytes into the client, expected under 0x%x",
			CrashpadSelfTerminateOffset-CrashpadClientEntryOffset, clientSize)
	}
}

// Operator new and the slot-span fault are flue addresses, so they must not be checked against the
// shim's much smaller image - the same mistake the login offsets already made once. Both sit inside
// flue's .text, which runs to 0xbc9cc00.
func TestFlueAllocationOffsetsBelongToFlue(t *testing.T) {
	const shimTextLimit, flueTextLimit = uint32(0x4E0000), uint32(0xbc9cc00)
	for name, off := range map[string]uint32{
		"FlueOperatorNewOffset":   FlueOperatorNewOffset,
		"FlueSlotSpanFaultOffset": FlueSlotSpanFaultOffset,
	} {
		if off < shimTextLimit {
			t.Fatalf("%s=0x%x is inside the shim image, so it is not a flue offset", name, off)
		}
		if off >= flueTextLimit {
			t.Fatalf("%s=0x%x is outside flue.dll's image", name, off)
		}
	}
}

func TestBrowserSideNoteNamesTheCrashpadAndAllocatorFindings(t *testing.T) {
	for _, want := range []string{"0x8349ee8", "0x8349ecd", "0x3d67565", "0x574d260", "crashpad"} {
		if !strings.Contains(BrowserSideNote, want) {
			t.Fatalf("note does not mention %q", want)
		}
	}
}

// The note used to claim the launcher counter at flue+0x2633e90 was trustworthy and that a zero there
// proved the request never reached the spawn layer. Hooking the same nine entry points inside the
// official browser, which has six live renderers, returns zero for all of them, so that claim was
// wrong. The note must now rest on the spawn hook instead, and must say so explicitly so nobody
// reinstates the counter argument.
func TestBrowserSideNoteRestsOnTheSpawnHookNotCounters(t *testing.T) {
	for _, want := range []string{"CreateProcessW", "six renderers", "counters read zero",
		"not evidence", "authenticated iLink session", "IlinkContextNoPB::Init", "reused pair"} {
		if !strings.Contains(BrowserSideNote, want) {
			t.Fatalf("note does not mention %q", want)
		}
	}
	for _, banned := range []string{"launcher counter is trustworthy", "160 pump ticks"} {
		if strings.Contains(BrowserSideNote, banned) {
			t.Fatalf("note still carries the withdrawn claim %q", banned)
		}
	}
}
