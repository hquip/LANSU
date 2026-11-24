package wxshim

import (
	"strings"
	"testing"
)

// The container and the flag are two different globals, and confusing them is what made an earlier
// round conclude the flag was not the lever: reading [flue+0xDC62690] as an object yields garbage,
// because that slot holds a pointer to the flag object.
func TestILinkContainerAndFlagAreDifferentGlobals(t *testing.T) {
	pairs := []struct {
		name string
		got  uint64
		want uint64
	}{
		{"ILinkServiceContainerSlot", ILinkServiceContainerSlot, 0xDC62DE8},
		{"ILinkServiceFlagSlot", ILinkServiceFlagSlot, 0xDC62690},
		{"EnsureILinkServiceOffset", EnsureILinkServiceOffset, 0x2646B80},
		{"ILinkServiceCreateOffset", ILinkServiceCreateOffset, 0x2656490},
		{"ILinkServiceBindOffset", ILinkServiceBindOffset, 0x423A7D0},
		{"ILinkServiceShutdownOffset", ILinkServiceShutdownOffset, 0x2647F40},
		{"ILinkServicePublishStoreOffset", ILinkServicePublishStoreOffset, 0x2646EDB},
		{"ILinkServiceClearStoreOffset", ILinkServiceClearStoreOffset, 0x26480E8},
		{"ILinkServiceBindingNameOffset", ILinkServiceBindingNameOffset, 0xBFE0EB5},
		{"AppletWebviewDomainOffset", AppletWebviewDomainOffset, 0x2C4F130},
		{"IlinkLaunchAppletOffset", IlinkLaunchAppletOffset, 0x2C6A730},
		{"IlinkRequestSendOffset", IlinkRequestSendOffset, 0x2C6F540},
		{"InboundDispatchOffset", InboundDispatchOffset, 0x4B9CA90},
		{"InboundForwardOffset", InboundForwardOffset, 0x4B9CBF8},
		{"InboundReturnOffset", InboundReturnOffset, 0x4B9CC02},
		{"TaskEnqueueOffset", TaskEnqueueOffset, 0x3875C0},
		{"RunnerRingBeginOffset", RunnerRingBeginOffset, 0x038},
		{"RunnerRingEndOffset", RunnerRingEndOffset, 0x040},
		{"RunnerRingReadOffset", RunnerRingReadOffset, 0x050},
		{"RunnerRingCountOffset", RunnerRingCountOffset, 0x058},
	}
	for _, p := range pairs {
		if p.got != p.want {
			t.Fatalf("%s = 0x%X, want 0x%X", p.name, p.got, p.want)
		}
	}
	if ILinkServiceContainerSlot == ILinkServiceFlagSlot {
		t.Fatal("container slot and flag slot must not be the same global")
	}
}

// The flag lives at +8 inside the object the slot points to, and shutdown at +9. A note that swapped
// them would send the next reader to the wrong branch of EnsureILinkService.
func TestILinkFlagFieldOffsets(t *testing.T) {
	if ILinkServiceEnableField != 0x08 {
		t.Fatalf("EnableILinkService field = 0x%X, want 0x08", ILinkServiceEnableField)
	}
	if ILinkServiceShutdownField != 0x09 {
		t.Fatalf("IsShuttingDown field = 0x%X, want 0x09", ILinkServiceShutdownField)
	}
	if ILinkServiceInstanceField != 0x28 {
		t.Fatalf("instance field = 0x%X, want 0x28", ILinkServiceInstanceField)
	}
}

// Every offset named in the note must sit inside flue's image. flue is huge and its layout is easy to
// guess wrong -- the section header reads (VirtualSize, VirtualAddress, SizeOfRawData,
// PointerToRawData), so .text is VirtualSize 0xBC9CBE4 at VirtualAddress 0x1000, .rdata is
// 0xBC9E000..0xDB67040, and .data is 0xDB68000..0xE031000. An earlier version of this test used
// 0x4E0000 as the .text bound (that is the *shim's* .text size) and 0xDB67040 as the data bound,
// which put the container global outside the image even though it lives in .data.
func TestILinkOffsetsAreInImage(t *testing.T) {
	const textStart, textEnd = 0x1000, 0xBC9D000
	const dataStart, dataEnd = 0xBC9E000, 0xE031000
	for name, off := range map[string]uint64{
		"EnsureILinkServiceOffset":       EnsureILinkServiceOffset,
		"ILinkServiceCreateOffset":       ILinkServiceCreateOffset,
		"ILinkServiceBindOffset":         ILinkServiceBindOffset,
		"ILinkServiceShutdownOffset":     ILinkServiceShutdownOffset,
		"ILinkServicePublishStoreOffset": ILinkServicePublishStoreOffset,
		"ILinkServiceClearStoreOffset":   ILinkServiceClearStoreOffset,
		"AppletWebviewDomainOffset":      AppletWebviewDomainOffset,
		"IlinkLaunchAppletOffset":        IlinkLaunchAppletOffset,
		"IlinkRequestSendOffset":         IlinkRequestSendOffset,
		"InboundDispatchOffset":          InboundDispatchOffset,
		"InboundForwardOffset":           InboundForwardOffset,
		"InboundReturnOffset":            InboundReturnOffset,
		"TaskEnqueueOffset":              TaskEnqueueOffset,
	} {
		if off < textStart || off >= textEnd {
			t.Fatalf("%s = 0x%X is outside flue .text", name, off)
		}
	}
	for name, off := range map[string]uint64{
		"ILinkServiceContainerSlot":     ILinkServiceContainerSlot,
		"ILinkServiceFlagSlot":          ILinkServiceFlagSlot,
		"ILinkServiceBindingNameOffset": ILinkServiceBindingNameOffset,
	} {
		if off < dataStart || off >= dataEnd {
			t.Fatalf("%s = 0x%X is outside flue data sections", name, off)
		}
	}
}

// The note has to keep the correction, because the wrong reading is the intuitive one.
func TestILinkNoteKeepsTheFlagCorrection(t *testing.T) {
	for _, want := range []string{
		"0xDC62DE8",
		"0xDC62690",
		"EnableILinkService",
		"IsShuttingDown",
		"0x2646EDB",
		"0x26480E8",
		"measurement artifact",
		"194",
		"122",
		"0x2656490",
	} {
		if !strings.Contains(ILinkserviceNote, want) {
			t.Fatalf("note does not mention %q", want)
		}
	}
}
