package wxshim

import (
	"strings"
	"testing"
)

// The command table must stay complete and internally consistent: a dropped slot would silently
// shrink the documented surface, and a duplicated id would make the enumeration useless for
// deciding which command to send.
func TestCommandTableCoversEverySlot(t *testing.T) {
	if len(CommandTable) != 39 {
		t.Fatalf("CommandTable has %d entries, want 39", len(CommandTable))
	}
	seen := map[int]bool{}
	for _, slot := range CommandTable {
		if slot.Slot < 0 || slot.Slot > 38 {
			t.Fatalf("slot %d out of range", slot.Slot)
		}
		if seen[slot.Slot] {
			t.Fatalf("slot %d listed twice", slot.Slot)
		}
		seen[slot.Slot] = true
	}
	for i := 0; i < 39; i++ {
		if !seen[i] {
			t.Fatalf("slot %d missing from the table", i)
		}
	}
}

func TestCommandTableStubsAndIdsAgree(t *testing.T) {
	for _, slot := range CommandTable {
		switch slot.Slot {
		case 11:
			// slot 11 is null in the shipped vtable: no function, no id.
			if slot.Offset != 0 || slot.MsgID != 0 {
				t.Fatalf("slot 11 must stay empty, got offset=0x%x id=0x%x", slot.Offset, slot.MsgID)
			}
			if slot.Domain {
				t.Fatal("an empty slot cannot be a webview-domain command")
			}
		case 0, 12, 18:
			// The three stubs share one function and answer a fixed code, not a message.
			if slot.Offset != 0x0FCD80 || slot.MsgID != 0 {
				t.Fatalf("slot %d must be the shared stub, got offset=0x%x id=0x%x",
					slot.Slot, slot.Offset, slot.MsgID)
			}
		default:
			if slot.Offset == 0 || slot.MsgID == 0 {
				t.Fatalf("slot %d has no function or no message id", slot.Slot)
			}
		}
	}
}

// Domain membership is the whole point of the enumeration, so it must line up with the browser's
// constant list in both directions.
func TestCommandDomainMatchesBrowserConstants(t *testing.T) {
	want := map[uint32]bool{}
	for _, id := range WebviewDomainIDs {
		want[id] = true
	}
	got := map[uint32]bool{}
	for _, slot := range CommandTable {
		if slot.Domain {
			got[slot.MsgID] = true
		}
	}
	// A slot id either equals a browser constant (the same method) or is that constant plus one
	// (the browser's list carries the request half of a request/response pair).
	for id := range got {
		if want[id] || want[id-1] {
			continue
		}
		t.Fatalf("slot id 0x%08x marked as domain but neither 0x%08x nor 0x%08x is a browser constant",
			id, id, id-1)
	}
	for id := range want {
		if !got[id] && !got[id+1] {
			t.Fatalf("browser constant 0x%08x has no matching command slot", id)
		}
	}
}

// The two ids that matter most must not drift: slot 10 is the only command we currently send and
// slot 29 is the JS delivery that creates renderers.
func TestCommandAnchorsArePinned(t *testing.T) {
	bySlot := map[int]CommandSlot{}
	for _, slot := range CommandTable {
		bySlot[slot.Slot] = slot
	}
	if got := bySlot[10]; got.Offset != CommandLaunchSenderOffset || got.MsgID != CommandLaunchMessageID {
		t.Fatalf("slot 10 = 0x%x/0x%08x, want 0x%x/0x%08x",
			got.Offset, got.MsgID, uint32(CommandLaunchSenderOffset), uint32(CommandLaunchMessageID))
	}
	if got := bySlot[29]; got.Offset != CommandDeliverJSOffset || got.MsgID != CommandDeliverJSMessageID {
		t.Fatalf("slot 29 = 0x%x/0x%08x, want 0x%x/0x%08x",
			got.Offset, got.MsgID, uint32(CommandDeliverJSOffset), uint32(CommandDeliverJSMessageID))
	}
	if got := bySlot[37]; got.Offset != CommandWebviewOpOffset || got.MsgID != CommandWebviewOpMessageID {
		t.Fatalf("slot 37 = 0x%x/0x%08x, want 0x%x/0x%08x",
			got.Offset, got.MsgID, uint32(CommandWebviewOpOffset), uint32(CommandWebviewOpMessageID))
	}
	if bySlot[26].MsgID != 0x35F0FB1B {
		t.Fatalf("slot 26 = 0x%08x, want the Reload id 0x35f0fb1b", bySlot[26].MsgID)
	}
}

func TestCommandSurfaceNoteKeepsTheFinding(t *testing.T) {
	for _, want := range []string{
		"shim+0x4DEE00", "flue+0x2C4F130", "flue+0x29D3700", "RenderProcessHostImpl::Init",
		"0x4AB78011", "0x159A4300", "122", "1250",
	} {
		if !strings.Contains(CommandSurfaceNote, want) {
			t.Fatalf("CommandSurfaceNote lost %q", want)
		}
	}
}
