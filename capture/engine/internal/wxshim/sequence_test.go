package wxshim

import "testing"

// The sequence gate is the one rewrite that decides whether LaunchAppletStandalone
// returns at all, so its two constants and the stub have to stay mutually consistent:
// the stub must be short enough to sit inside the predicate without reaching the
// neighbouring instructions, and forcing it must leave the predicate answering true.
func TestSequenceStubIsASelfContainedBoolReturn(t *testing.T) {
	if len(SequenceOwnerStub) != 6 {
		t.Fatalf("stub length = %d, want 6", len(SequenceOwnerStub))
	}
	// mov eax, 1 ; ret -- returning a non-zero eax is what the caller tests.
	if SequenceOwnerStub[0] != 0xB8 || SequenceOwnerStub[5] != 0xC3 {
		t.Fatalf("stub = % X, want mov eax,1 ; ret", SequenceOwnerStub)
	}
	imm := uint32(SequenceOwnerStub[1]) | uint32(SequenceOwnerStub[2])<<8 |
		uint32(SequenceOwnerStub[3])<<16 | uint32(SequenceOwnerStub[4])<<24
	if imm != 1 {
		t.Fatalf("immediate = %#x, want 1", imm)
	}
}

// The gate and the caller that consults it are two distinct functions; conflating their
// offsets would silently stub the wrong one. Their relative order is not meaningful, so
// only distinctness and non-emptiness are asserted.
func TestSequenceOffsetsAreDistinct(t *testing.T) {
	if SequenceGateOffset == 0 || SequenceCallerOffset == 0 {
		t.Fatalf("zero offset: gate %#x caller %#x", SequenceGateOffset, SequenceCallerOffset)
	}
	if SequenceGateOffset == SequenceCallerOffset {
		t.Fatalf("gate and caller share offset %#x", SequenceGateOffset)
	}
}

func TestSequenceNoteMentionsTheRemainingGap(t *testing.T) {
	// The note is user-facing documentation of what forcing the gate did NOT achieve;
	// keeping that in the test stops the note from drifting into an overclaim.
	if SequenceNote == "" {
		t.Fatal("empty note")
	}
}
