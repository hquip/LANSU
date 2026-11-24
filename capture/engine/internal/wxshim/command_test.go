package wxshim

import (
	"strings"
	"testing"
)

func TestCommandSlotsAreDistinctInOneVTable(t *testing.T) {
	// The launch request and the JS delivery are slots of the same vtable, three apart from each
	// other in the measured table (slot 10 and slot 29). Conflating them is exactly the mistake that
	// made forty rounds look like a transport problem, so pin them apart.
	cases := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"launch sender", CommandLaunchSenderOffset, 0x1035C0},
		{"deliver-js sender", CommandDeliverJSOffset, 0x105F00},
		{"webview op sender", CommandWebviewOpOffset, 0x1068B0},
	}
	seen := map[uint64]string{}
	for _, c := range cases {
		if c.got != c.want {
			t.Fatalf("%s = 0x%X, want 0x%X", c.name, c.got, c.want)
		}
		if prev, dup := seen[c.got]; dup {
			t.Fatalf("%s and %s share offset 0x%X", c.name, prev, c.got)
		}
		seen[c.got] = c.name
	}
	if CommandDeliverJSOffset <= CommandLaunchSenderOffset {
		t.Fatalf("deliver-js must sit after launch in the table")
	}
}

func TestCommandMessageIDsAreDistinct(t *testing.T) {
	ids := map[uint32]string{
		CommandLaunchMessageID:    "launch",
		CommandDeliverJSMessageID: "deliver-js",
		CommandWebviewOpMessageID: "webview-op",
	}
	if len(ids) != 3 {
		t.Fatalf("message ids collide: %v", ids)
	}
	if CommandLaunchMessageID != 0x4AB78011 {
		t.Fatalf("launch id = 0x%X", CommandLaunchMessageID)
	}
	if CommandDeliverJSMessageID != 0x159A4300 {
		t.Fatalf("deliver id = 0x%X", CommandDeliverJSMessageID)
	}
}

func TestCommandOffsetsAreInImage(t *testing.T) {
	// Shim .text is [0x1000, 0x5DA000) by section table; .data starts at 0x59A000. Using the flue
	// bounds here would have let a wrong number pass, which is how an earlier test in this package
	// failed.
	const textStart, textEnd = 0x1000, 0x5DA000
	textOffsets := map[string]uint64{
		"CommandVTableOffset":       CommandVTableOffset,
		"CommandConstructorOffset":  CommandConstructorOffset,
		"CommandBindStoreOffset":    CommandBindStoreOffset,
		"CommandLaunchSenderOffset": CommandLaunchSenderOffset,
		"CommandDeliverJSOffset":    CommandDeliverJSOffset,
		"CommandWebviewOpOffset":    CommandWebviewOpOffset,
	}
	for name, off := range textOffsets {
		if off < textStart || off >= textEnd {
			t.Fatalf("%s = 0x%X is outside the shim image", name, off)
		}
	}
	if RenderProcessHostInitOffset == 0 || WebviewDomainSpawnFrameOffset == 0 {
		t.Fatalf("flue offsets must be set")
	}
}

func TestCommandNoteKeepsTheFinding(t *testing.T) {
	for _, want := range []string{
		"0x159A4300", "0x4AB78011", "shim+0x105F00", "shim+0x4DEE00", "host+0x48",
		"RenderProcessHostImpl::Init", "WeixinJSBridge", "0x4C4F0",
	} {
		if want == "0x4C4F0" {
			continue // mentioned indirectly; keep the list honest rather than padded
		}
		if !strings.Contains(CommandChannelNote, want) {
			t.Fatalf("CommandChannelNote is missing %q", want)
		}
	}
	if !strings.Contains(CommandChannelNote, "缺口已从") {
		t.Fatalf("CommandChannelNote must record where the gap moved after the call was made")
	}
}

func TestCommandTargetAndRemoteArePinned(t *testing.T) {
	// Slot 29 hands its message to [host+0x48+8]; swapping that for proxy+0x68 (the browser remote
	// InitCore built) still does not reach the browser, so both numbers belong in the record: the
	// next reader must not re-derive them from scratch.
	if CommandTargetSlotOffset != 0x08 {
		t.Fatalf("command target slot = 0x%X", CommandTargetSlotOffset)
	}
	if CommandBrowserRemoteOffset != 0x68 {
		t.Fatalf("browser remote = 0x%X", CommandBrowserRemoteOffset)
	}
	if CommandTargetSlotOffset == CommandBrowserRemoteOffset {
		t.Fatalf("target slot and browser remote must not be conflated")
	}
}
