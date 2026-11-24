package wxshim

import (
	"strings"
	"testing"
)

func TestReaderVTableIsItsOwnTable(t *testing.T) {
	// The two tables share one slot and that is exactly how they were mistaken
	// for each other: slot 0 of the object's table and slot 11 of the neighbour
	// both hold the poster.
	if ReaderVTableOffset == ReaderRemoteVTableOffset {
		t.Fatal("the reader table and its remote table cannot be the same address")
	}
	if ReaderPostOffset != 0x123610 || ReaderTaskOffset != 0x124190 {
		t.Fatalf("poster/task moved: post=0x%x task=0x%x", ReaderPostOffset, ReaderTaskOffset)
	}
}

func TestReaderOffsetsStayWithinTheAllocation(t *testing.T) {
	// Bring-up allocates 0x130 bytes for this object; a field beyond that would
	// be reading a neighbour, which is how the earlier "both ends in one
	// process" conclusion was manufactured. Widths differ, so pair each offset
	// with the size of the field that lives there - checking every field as if
	// it were eight bytes rejects the byte flags at 0xD8 and 0x12A.
	const alloc = 0x130
	for _, f := range []struct {
		name string
		off  uint32
		size uint32
	}{
		{"refcount", ReaderRefCountOffset, 4},
		{"repost", ReaderRepostSlotOff, 8},
		{"remote", ReaderRemoteOffset, 8},
		{"policy", ReaderPolicyOffset, 8},
		{"self", ReaderSelfOffset, 8},
		{"pipe", ReaderPipeOffset, 8},
		{"owner", ReaderOwnerOffset, 8},
		{"flags", ReaderFlagsOffset, 4},
		{"read landed", ReaderReadLandedOff, 1},
		{"capacity", ReaderCapacityOffset, 8},
		{"queued", ReaderQueuedOffset, 8},
		{"head", ReaderQueueHeadOff, 8},
		{"delivered", ReaderDeliveredFlagIn, 1},
	} {
		if f.off+f.size > alloc {
			t.Fatalf("field %q at 0x%x (%d bytes) runs past the 0x%x allocation", f.name, f.off, f.size, alloc)
		}
	}
}

func TestReaderPipeLookupFindsTheOneThatDrained(t *testing.T) {
	s, ok := ReaderForPipe(0x2F0)
	if !ok {
		t.Fatal("the reader holding 0x2F0 must be in the sample set")
	}
	if s.Queued != 3 || s.Capacity != 4 {
		t.Fatalf("unexpected sample: %+v", s)
	}
	if _, ok := ReaderForPipe(0x9FF); ok {
		t.Fatal("an unknown handle must not name a reader")
	}
}

func TestReaderSamplesAllHaveAPosterAndAPipe(t *testing.T) {
	if len(ReaderSamples) != 3 {
		t.Fatalf("bring-up builds three readers, sample has %d", len(ReaderSamples))
	}
	seen := map[uint16]bool{}
	for _, s := range ReaderSamples {
		if s.Pipe == 0 || s.Repost == 0 {
			t.Fatalf("sample without a pipe or repost slot: %+v", s)
		}
		if s.Queued > s.Capacity {
			t.Fatalf("queue depth beyond capacity: %+v", s)
		}
		if seen[s.Pipe] {
			t.Fatalf("duplicate pipe handle 0x%x", s.Pipe)
		}
		seen[s.Pipe] = true
	}
}

func TestReaderNoteKeepsTheThreeWrongTurnings(t *testing.T) {
	for _, want := range []string{
		"shim+0x4E40F0",
		"slot 0 = shim+0x123610",
		"shim+0x4E4098 is a different table",
		"+0xA8",
		"+0x38",
		"is not a loop",
		"+0xD8",
		"shim+0x114720",
		"shim+0x124410",
		"did not mint aborts the generation",
	} {
		if !strings.Contains(ReaderNote, want) {
			t.Fatalf("note does not contain %q", want)
		}
	}
	if strings.Contains(ReaderNote, "the shim has no reader") {
		t.Fatal("note must not restate the retired claim as if it were current")
	}
}

func TestReaderSampleNoteNamesTheDrain(t *testing.T) {
	for _, want := range []string{"0x2F0", "from 3 to 0", "112-byte frame", "never handed a minted frame"} {
		if !strings.Contains(ReaderSampleNote, want) {
			t.Fatalf("sample note does not contain %q", want)
		}
	}
}

func TestReaderFamilyNoteRecordsTheZeroThatMeantNothing(t *testing.T) {
	for _, want := range []string{
		"shim+0x124190",
		"0x124344 and 0x12424A read zero",
		"Recording the return address at the entry names the callers",
		"shim+0x123EB0 is entered from shim+0x1C4A13 inside 0x1C48F0..0x1C4B1A",
		"three consecutive indirect calls through the mojo dispatch slot",
		"shim+0x124410 is entered only from shim+0x1239F0",
		"slot 2 of this reader's own vtable",
		"0x1240D9 and the task body's at 0x1242A0 are never taken",
		"the deliver that does run is the vtable operation rather than a read result being handed on",
		"the same confident zero as reading a vtable at the wrong base",
		"r8d at 0x70",
		"the vtable path with r8d = 4",
		"is not the read length",
		"ReadFile takes its byte count from the fetched task",
		"every item that was read failed that comparison",
		"not established by this sample",
	} {
		if !strings.Contains(ReaderFamilyNote, want) {
			t.Fatalf("family note does not contain %q", want)
		}
	}
}

func TestReaderFamilyRejectionIsPinned(t *testing.T) {
	// The two lengths are the whole point of the last measurement: the read path
	// is entered with the frame's length and the vtable path with something
	// else, so they cannot be the same hand-over.
	if ReaderFamilyServedLength == ReaderSlotDeliverLength {
		t.Fatalf("both deliveries ran with r8d = 0x%x, so this sample cannot tell them apart",
			ReaderFamilyServedLength)
	}
	if ReaderFamilyServedLength != 0x70 {
		t.Fatalf("the family entry was measured with r8d = 0x%x, expected the 112-byte frame",
			ReaderFamilyServedLength)
	}
	// The identity test has to precede the jump that rejects the item, and the
	// rejection has to land before the deliver call it skips - otherwise the
	// zero would mean something else entirely.
	if !(ReaderFamilyIdentityTestOffset < ReaderFamilyRejectOffset) {
		t.Fatal("the rejection must follow the comparison that causes it")
	}
	if !(ReaderFamilyRejectOffset < ReaderFamilyDeliverSiteOffset) {
		t.Fatal("the rejection must jump past the deliver call, not through it")
	}
	for name, got := range map[string]uint32{
		"ReaderFamilyIdentityTestOffset": ReaderFamilyIdentityTestOffset,
		"ReaderFamilyRejectOffset":       ReaderFamilyRejectOffset,
	} {
		if got < 0x1000 || got >= 0x5DA000 {
			t.Fatalf("%s = 0x%x is outside .text", name, got)
		}
	}
}

func TestReaderFamilyRingNoteKeepsTheThirdMeaning(t *testing.T) {
	// The whole value of this note is that it replaces wrong readings of the same
	// zero with the bytes that settle the question, and that it also records the
	// refutation of the first replacement. If any of the numbers, the instruction
	// sequence, or the two-frame result goes missing, the next reader is back to
	// guessing.
	for _, want := range []string{
		"item8=0x70",
		"want=0x70",
		"queued=1",
		"cap=0x4",
		"end=0x1",
		"flag9=0x0",
		"the comparison at 0x123FD4 passes",
		"the ring is not empty",
		"the rejection flag at 0xB9 is clear",
		"0x123FE5 compares it with +0xB0",
		"0x123FEC is jne 0x1240B9",
		"jump to the deliver tail when the two differ",
		"LAUNCH_REPEAT=2",
		"queued=2, cap=0x4, end=0x2",
		"the deliver call site from the read path still reads zero",
		"Two items change nothing",
		"is the open question",
		"exit code 3221225501",
	} {
		if !strings.Contains(ReaderFamilyRingNote, want) {
			t.Fatalf("the ring note does not contain %q", want)
		}
	}
	// The retired claim must be marked as refuted, not merely absent: a reader who
	// remembers it needs to find it named and contradicted.
	if !strings.Contains(ReaderFamilyRingNote, "was tested and is wrong") {
		t.Fatal("the note has to name the refuted explanation as refuted")
	}
	if !strings.Contains(ReaderFamilyRingNote, "a single frame can never be delivered") {
		t.Fatal("the note has to quote the claim it refutes")
	}
}

func TestReaderFamilyRingSitesArePinned(t *testing.T) {
	// These four offsets are the branch the note describes. Getting one of them
	// wrong silently turns the conclusion back into a guess: advance before the
	// test, test at 0x123FD4, branch at 0x123FEC, deliver tail at 0x1240B9.
	if !(ReaderFamilyAdvanceOffset < ReaderFamilyIdentityTestOffset) {
		t.Fatal("the cursor has to be advanced before it is compared")
	}
	if !(ReaderFamilyIdentityTestOffset < ReaderFamilyBranchOffset) {
		t.Fatal("the identity test precedes the branch that follows it")
	}
	if !(ReaderFamilyBranchOffset < ReaderFamilyDeliverTailOffset) {
		t.Fatal("the deliver tail is reached from the branch, not before it")
	}
	// These five offsets are object-relative, not rdi-relative: the family entry
	// is handed the policy subobject at +0x70 and recovers the base itself, so
	// the fields it reads sit 0x70 higher on the object. They therefore land on
	// the same addresses the 0x4E40F0 reader reports, which is the check that
	// keeps the two descriptions from drifting apart again.
	for off, name := range map[uint32]string{
		ReaderFamilyRingOffset:       "ReaderFamilyRingOffset",
		ReaderFamilyCapOffset:        "ReaderFamilyCapOffset",
		ReaderFamilyCursorOffset:     "ReaderFamilyCursorOffset",
		ReaderFamilyEndOffset:        "ReaderFamilyEndOffset",
		ReaderFamilyRejectFlagOffset: "ReaderFamilyRejectFlagOffset",
	} {
		if off >= 0x130 {
			t.Fatalf("%s = 0x%x is past the allocation", name, off)
		}
		if off <= ReaderPolicyOffset {
			t.Fatalf("%s = 0x%x is not past the policy pointer", name, off)
		}
	}
	if ReaderFamilyRingOffset == ReaderFamilyCursorOffset ||
		ReaderFamilyCapOffset == ReaderFamilyEndOffset {
		t.Fatal("the ring fields must not share an offset")
	}
	if ReaderFamilyCursorOffset != ReaderQueuedOffset {
		t.Fatalf("cursor = 0x%x, but the reader class reports its queued count at 0x%x",
			ReaderFamilyCursorOffset, ReaderQueuedOffset)
	}
	if ReaderFamilyEndOffset != ReaderQueueHeadOff {
		t.Fatalf("end marker = 0x%x, but the reader class reports the head at 0x%x",
			ReaderFamilyEndOffset, ReaderQueueHeadOff)
	}
	if ReaderFamilyCapOffset != ReaderCapacityOffset {
		t.Fatalf("capacity = 0x%x, but the reader class reports it at 0x%x",
			ReaderFamilyCapOffset, ReaderCapacityOffset)
	}
	if ReaderFamilyCursorOffset == ReaderPipeOffset {
		t.Fatal("the cursor must not alias the pipe handle: that collision is what made an external probe write a ring bound into a handle")
	}
}

func TestReaderFamilySitesArePinned(t *testing.T) {
	for name, got := range map[string]uint32{
		"ReaderFamilyEntryOffset":       ReaderFamilyEntryOffset,
		"ReaderFamilyReadOffset":        ReaderFamilyReadOffset,
		"ReaderFamilyDeliverSiteOffset": ReaderFamilyDeliverSiteOffset,
		"ReaderDeliverSlotSiteOffset":   ReaderDeliverSlotSiteOffset,
		"ReaderFamilyCallerOffset":      ReaderFamilyCallerOffset,
		"ReaderFamilyCallSiteOffset":    ReaderFamilyCallSiteOffset,
	} {
		if got < 0x1000 || got >= 0x5DA000 {
			t.Fatalf("%s = 0x%x is outside .text", name, got)
		}
	}
	// The deliver site must come after the read it follows, and both must sit
	// inside the family entry whose prologue the tracer patches.
	if !(ReaderFamilyEntryOffset < ReaderFamilyReadOffset) {
		t.Fatal("read site must be inside the family entry")
	}
	if !(ReaderFamilyReadOffset < ReaderFamilyDeliverSiteOffset) {
		t.Fatal("deliver site must follow the read it consumes")
	}
	if ReaderDeliverSlotSiteOffset >= ReaderFamilyEntryOffset {
		t.Fatal("the deliver that runs belongs to a function before the family")
	}
	// The measured caller must contain the measured return address, so a caller
	// log can be read as "entered from inside that function".
	if !(ReaderFamilyCallerOffset < ReaderFamilyCallSiteOffset) {
		t.Fatal("call site must lie inside the measured caller")
	}
}

// TestReaderPeerNoteKeepsTheTwoObjectsApart pins the measurement that stopped the
// family entry and the deliver site from being read as one reader. The same field
// reads 0x2 at one site and 0x300 at the other, which is only explicable if +0xA8 is
// the ring cursor in one class and the pipe in the other; a note that lost either
// number would let the next reader repeat the conflation, and a note that kept the
// retired claims would send them looking for a transport defect that is not there.
func TestReaderPeerNoteKeepsTheTwoObjectsApart(t *testing.T) {
	for _, want := range []string{
		"At the family entry that pointer is the policy subobject and the field reads 0x2",
		"at the deliver site the pointer is the reader itself and the field reads 0x300",
		"read relative to the base, the family entry's cursor is at ReaderFamilyCursorOffset",
		"an external probe that looked for the cursor at the object's +0xA8 found the pipe handle",
		"three 112-byte writes on handle 0x300",
		"the same 112-byte handshake envelope",
		"taken, recognised, and freed rather than answered",
		"cost two hosts",
		"removed rather than repaired",
	} {
		if !strings.Contains(ReaderPeerNote, want) {
			t.Fatalf("ReaderPeerNote does not contain %q", want)
		}
	}
	for _, stale := range []string{
		"the host never reads a pipe",
		"the frame was never delivered anywhere",
		"both of its ends in the host process",
	} {
		if strings.Contains(ReaderPeerNote, stale) {
			t.Fatalf("ReaderPeerNote still carries the retired claim %q", stale)
		}
	}
}
