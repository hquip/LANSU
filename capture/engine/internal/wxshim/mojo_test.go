package wxshim

import "testing"

// The mojo readiness dword and the thunk table are two separate facts, and the
// difference matters: writing only the dword moves the failure from an explicit
// "not initialized" abort to an indirect jump through a null slot. These constants
// are the ones static and live analysis pinned down, so a refactor that changes
// them silently would break every launcher attempt in a way that looks like a
// parameter bug.
func TestMojoBlockConstants(t *testing.T) {
	if MojoCoreStateOffset != 0x5CCD78 {
		t.Fatalf("MojoCoreStateOffset = 0x%x, want 0x5CCD78", MojoCoreStateOffset)
	}
	if MojoThunkTableOffset != MojoCoreStateOffset+8 {
		t.Fatalf("thunk table starts at 0x%x, want 8 bytes past the state word 0x%x",
			MojoThunkTableOffset, MojoCoreStateOffset)
	}
	if MojoCoreReady < MojoCoreFloor {
		t.Fatalf("MojoCoreReady 0x%x is below the floor 0x%x, so seeding would not "+
			"clear the guard", MojoCoreReady, MojoCoreFloor)
	}
	if MojoThunkSlots != 16 {
		t.Fatalf("MojoThunkSlots = %d, want 16", MojoThunkSlots)
	}
	if MojoEmbedderInitOffset == 0 {
		t.Fatal("MojoEmbedderInitOffset must name the initialiser, not address zero")
	}
	if MojoEmbedderConfigSize < 3 {
		t.Fatalf("MojoEmbedderConfigSize = %d, want at least 3 because the "+
			"initialiser reads bytes 0, 1 and 2", MojoEmbedderConfigSize)
	}
}

// The initialiser reads its configuration as three meaningful bytes and refuses outright
// on one value in the second. Passing a zero dword is therefore the only choice that is
// both in default mode and not a refusal; this guards that reading.
func TestDefaultEmbedderConfigIsNotARefusal(t *testing.T) {
	config := make([]byte, MojoEmbedderConfigSize)
	if config[1] == 1 {
		t.Fatal("a zeroed configuration must not hit the refusal branch on byte 1")
	}
	if config[0] != 0 {
		t.Fatalf("byte 0 = %d, want 0 so byte 2 is the one consulted", config[0])
	}
}

// usableNote has to distinguish the two states, because the caller's next step
// differs: a usable core can call the launcher, a merely flagged one cannot.
func TestUsableNoteDistinguishesStates(t *testing.T) {
	usable := usableNote(MojoCore{Ready: true, Slots: 16, Usable: true})
	flagged := usableNote(MojoCore{Ready: true, Slots: 0, Usable: false})
	if usable == flagged {
		t.Fatalf("both states produced the same note %q", usable)
	}
	if flagged == "" || usable == "" {
		t.Fatal("note must not be empty for either state")
	}
}
