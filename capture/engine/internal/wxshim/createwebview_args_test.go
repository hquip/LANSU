package wxshim

import "testing"

// Slot 19 is the only command that makes the browser create an applet webview, so its argument
// shape is the whole contract a parent-side implementation has to satisfy. Pinning the store sites
// keeps the shape honest: a change in any of them means the caller now has to pass something
// different.
func TestCreateWebviewArgumentStoresAreOrdered(t *testing.T) {
	sites := []struct {
		name string
		off  uint32
	}{
		{"arg1", CommandCreateWebviewArg1StoreOffset},
		{"arg2", CommandCreateWebviewArg2StoreOffset},
		{"arg4", CommandCreateWebviewArg4AppendOffset},
		{"arg8", CommandCreateWebviewArg8StoreOffset},
		{"send", CommandCreateWebviewSendOffset},
	}
	for i := 1; i < len(sites); i++ {
		if sites[i].off <= sites[i-1].off {
			t.Fatalf("%s (0x%x) must follow %s (0x%x)",
				sites[i].name, sites[i].off, sites[i-1].name, sites[i-1].off)
		}
	}
	if sites[0].off <= CommandCreateWebviewOffset {
		t.Fatalf("first store 0x%x must be inside the sender 0x%x",
			sites[0].off, uint32(CommandCreateWebviewOffset))
	}
	if CommandCreateWebviewReleaseOffset <= CommandCreateWebviewSendOffset {
		t.Fatalf("release 0x%x must follow the send 0x%x",
			uint32(CommandCreateWebviewReleaseOffset), uint32(CommandCreateWebviewSendOffset))
	}
}

// The two register arguments land in the message body at +8/+0xc, so their store offsets differ by
// exactly the ten bytes between the two adjacent `mov dword ptr` instructions.
func TestCreateWebviewRegisterArgumentsAreAdjacent(t *testing.T) {
	if gap := CommandCreateWebviewArg2StoreOffset - CommandCreateWebviewArg1StoreOffset; gap != 0x0A {
		t.Fatalf("arg1/arg2 stores are 0x%x apart, want 0x0a", gap)
	}
	if CommandCreateWebviewArgCount != 8 {
		t.Fatalf("slot 19 takes %d arguments, want 8", CommandCreateWebviewArgCount)
	}
}

// The stack arguments are read from the caller's frame, so their fields are one qword apart and the
// dword-carrying pointer is the only one that is not a variant.
func TestCreateWebviewStackArgumentsAreContiguous(t *testing.T) {
	if CommandCreateWebviewArg6Field-CommandCreateWebviewArg5Field != 8 {
		t.Fatalf("arg5/arg6 fields are 0x%x apart, want 8",
			CommandCreateWebviewArg6Field-CommandCreateWebviewArg5Field)
	}
	if CommandCreateWebviewArg7Field-CommandCreateWebviewArg6Field != 8 {
		t.Fatalf("arg6/arg7 fields are 0x%x apart, want 8",
			CommandCreateWebviewArg7Field-CommandCreateWebviewArg6Field)
	}
	if CommandCreateWebviewArg8Field-CommandCreateWebviewArg7Field != 8 {
		t.Fatalf("arg7/arg8 fields are 0x%x apart, want 8",
			CommandCreateWebviewArg8Field-CommandCreateWebviewArg7Field)
	}
	if CommandCreateWebviewArg8Field != 0x158 {
		t.Fatalf("arg8 field = 0x%x, want 0x158", CommandCreateWebviewArg8Field)
	}
}

// Slot 19 sends through [this+8], which for the host's command object is the same remote the launch
// send uses. Getting that field wrong is indistinguishable from "the browser ignores the command",
// because the message is assembled and then handed to an object that drops it.
func TestCreateWebviewSendsThroughTheReceiverField(t *testing.T) {
	if CommandCreateWebviewReceiverField != CommandTargetSlotOffset {
		t.Fatalf("slot 19 reads [this+0x%x] but the command object's receiver is at +0x%x",
			CommandCreateWebviewReceiverField, CommandTargetSlotOffset)
	}
	if CommandCreateWebviewSendOffset <= CommandCreateWebviewArg8StoreOffset {
		t.Fatalf("send 0x%x must follow the last store 0x%x",
			uint32(CommandCreateWebviewSendOffset), uint32(CommandCreateWebviewArg8StoreOffset))
	}
	const textStart, textEnd = 0x1000, 0x5DA000
	for name, off := range map[string]uint32{
		"arg1":    CommandCreateWebviewArg1StoreOffset,
		"arg2":    CommandCreateWebviewArg2StoreOffset,
		"arg4":    CommandCreateWebviewArg4AppendOffset,
		"arg8":    CommandCreateWebviewArg8StoreOffset,
		"send":    CommandCreateWebviewSendOffset,
		"release": CommandCreateWebviewReleaseOffset,
	} {
		if off < textStart || off >= textEnd {
			t.Fatalf("%s = 0x%x outside .text", name, off)
		}
	}
}

// The seventh argument is a variant, not a pointer, and getting that wrong produces the same trap
// address as an argument-count mistake. Both faults have been measured: a null seventh argument
// faults reading 0x18, an uninitialised one carried tag 0xe8 into the bounds check, and a zeroed
// buffer with tag 0 is the only shape that returns through 0xFD171. Keeping these four numbers
// together pins the mechanism so a later change cannot quietly turn a shape bug back into a
// "cookie failure" story.
func TestCreateWebviewSeventhArgumentIsAVariant(t *testing.T) {
	if CommandCreateWebviewArg7VariantTag != 0x18 {
		t.Fatalf("variant tag offset = 0x%x, want 0x18", CommandCreateWebviewArg7VariantTag)
	}
	if CommandCreateWebviewArg7TagLimit != 8 {
		t.Fatalf("tag limit = %d, want 8", CommandCreateWebviewArg7TagLimit)
	}
	if CommandCreateWebviewArg7ConsumerOffset != 0xFD0D0 {
		t.Fatalf("arg7 consumer = 0x%x", uint32(CommandCreateWebviewArg7ConsumerOffset))
	}
	if CommandCreateWebviewArg7TagZeroArm != 0xFD171 {
		t.Fatalf("tag 0 arm = 0x%x", uint32(CommandCreateWebviewArg7TagZeroArm))
	}
	// The trap sits just past the consumer's normal return, which is why a shape failure reports
	// the consumer's own tail rather than a call site.
	if CommandStackCookieTrap <= CommandCreateWebviewArg7ConsumerOffset {
		t.Fatalf("trap 0x%x must be past the consumer 0x%x",
			uint32(CommandStackCookieTrap), uint32(CommandCreateWebviewArg7ConsumerOffset))
	}
}
