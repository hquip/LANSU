package wxshim

import (
	"strings"
	"testing"
)

func TestCommandStreamMatchesTheCommandTable(t *testing.T) {
	byID := make(map[uint32]CommandSlot, len(CommandTable))
	for _, s := range CommandTable {
		byID[s.MsgID] = s
	}
	for _, e := range CommandStream {
		s, ok := byID[e.MsgID]
		if !ok {
			// 0x5FCBFB22 comes from a caller outside the command object; it has no table slot.
			if e.Slot == 0 {
				continue
			}
			t.Fatalf("stream id 0x%08x is not in CommandTable", e.MsgID)
		}
		if s.Slot != e.Slot {
			t.Fatalf("stream id 0x%08x attributed to slot %d, table says %d", e.MsgID, e.Slot, s.Slot)
		}
	}
}

func TestCommandStreamPutsCreateBeforeDelivery(t *testing.T) {
	create, deliver := -1, -1
	for i, e := range CommandStream {
		switch e.MsgID {
		case CommandCreateWebviewID:
			create = i
		case CommandDeliverJSMessageID:
			deliver = i
		}
	}
	if create < 0 || deliver < 0 {
		t.Fatalf("stream must contain both create (0x%08x) and delivery (0x%08x), got %+v",
			CommandCreateWebviewID, CommandDeliverJSMessageID, CommandStream)
	}
	if create > deliver {
		t.Fatalf("create (index %d) must precede delivery (index %d): delivery addresses a webview "+
			"that does not exist otherwise", create, deliver)
	}
}

func TestCommandCreateSlotIsPinned(t *testing.T) {
	if got := CommandTable[19]; got.Slot != 19 || got.MsgID != CommandCreateWebviewID ||
		got.Offset != CommandCreateWebviewOffset {
		t.Fatalf("slot 19 must stay create-webview (0x%08x at 0x%x), got %+v",
			CommandCreateWebviewID, CommandCreateWebviewOffset, got)
	}
	if CommandCreateWebviewCallerOffset != 0x368C28 {
		t.Fatalf("caller offset moved: 0x%x", CommandCreateWebviewCallerOffset)
	}
}

func TestCommandRemoteBranchFieldsAreDistinct(t *testing.T) {
	if CommandRemoteChannelField == CommandRemoteLinkedFlag {
		t.Fatal("the cached-channel field and the linked flag must not collide")
	}
	if CommandRemoteChannelField != 0xC8 || CommandRemoteLinkedFlag != 0x178 {
		t.Fatalf("remote branch fields moved: channel=0x%x linked=0x%x",
			CommandRemoteChannelField, CommandRemoteLinkedFlag)
	}
}

func TestCommandStreamNoteKeepsTheFourArgumentTrap(t *testing.T) {
	for _, want := range []string{"0x368C28", "rsp+0x150", "rsp+0x158", "never returns", "0x4AB78011"} {
		if !strings.Contains(CommandStreamNote, want) {
			t.Fatalf("CommandStreamNote must keep %q so the trap survives edits", want)
		}
	}
}
