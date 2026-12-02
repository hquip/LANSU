//go:build windows

package wxhost

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"
)

func frame(name uint64, seq uint32, payload int) []byte {
	total := 24 + payload
	raw := make([]byte, total)
	raw[0] = 16
	raw[4] = byte(total)
	raw[5] = byte(total >> 8)
	raw[8] = byte(name)
	raw[9] = byte(name >> 8)
	raw[10] = byte(name >> 16)
	raw[11] = byte(name >> 24)
	// Observed frames carry 0x140018 at offset 0x10, i.e. 18 00 14 00: a fixed block length of 0x18
	// in the low word and a free-running counter in the high word. Nothing is written at 0x14 or above
	// beyond the 0x18 counter, because nothing in the protocol has claimed those offsets yet.
	raw[0x10] = 0x18
	raw[0x12] = 0x14
	raw[0x18] = byte(seq)
	return raw
}

func TestParseParentFrameCopiesTheBytes(t *testing.T) {
	raw := frame(0x4ab78011, 14, 88)
	f, err := ParseParentFrame(raw, time.Now())
	if err != nil {
		t.Fatalf("ParseParentFrame: %v", err)
	}
	if f.Total != uint32(len(raw)) || f.ID != 0x4ab78011 || f.Word18 != 14 {
		t.Fatalf("parsed %+v, want total=%d id=0x4ab78011 w18=14", f, len(raw))
	}
	// The 64-bit view is the two halves concatenated: this fixture writes the name into the low
	// half and leaves offset 0xc zero, so ID equals the name here. Captured frames differ -- they
	// carry a real sequence number at 0xc.
	if f.Name != 0x4ab78011 || f.Seq != 0 {
		t.Fatalf("Name = 0x%x Seq = %d, want 0x4ab78011 and 0", f.Name, f.Seq)
	}
	if f.Word10 != 0x140018 {
		t.Fatalf("Word10 = 0x%x, want 0x140018", f.Word10)
	}
	// The reader reuses one buffer; a frame that aliased it would change under the transcript.
	for i := range raw {
		raw[i] = 0xff
	}
	if f.Raw[0] != 16 || f.Hex != hex.EncodeToString(f.Raw) {
		t.Fatalf("frame aliases the caller's buffer")
	}
}

// TestParseParentFrameReadsEachOffsetOnce pins the field layout to the offsets it came from. The
// earlier struct printed the 0x10 dword twice, once as Word10 and once as "size", which the live
// reader exposed as size=1310744 = 0x00140018.
func TestParseParentFrameReadsEachOffsetOnce(t *testing.T) {
	raw := frame(0x05060708, 9, 88)
	// The helper writes only the low dword of the identifier; set the high one here so the assertion
	// can prove the reader takes all eight bytes rather than the low half twice.
	raw[12] = 0x04
	raw[13] = 0x03
	raw[14] = 0x02
	raw[15] = 0x01
	raw[0x10] = 0xaa
	raw[0x11] = 0xbb
	raw[0x12] = 0xcc
	raw[0x13] = 0xdd
	raw[0x14] = 0x11
	raw[0x15] = 0x22
	raw[0x16] = 0x33
	raw[0x17] = 0x44
	raw[0x18] = 0x77
	f, err := ParseParentFrame(raw, time.Now())
	if err != nil {
		t.Fatalf("ParseParentFrame: %v", err)
	}
	if f.Word10 != 0xddccbbaa {
		t.Fatalf("Word10 = 0x%x, want 0xddccbbaa", f.Word10)
	}
	if f.Word14 != 0x44332211 {
		t.Fatalf("Word14 = 0x%x, want 0x44332211", f.Word14)
	}
	if f.Word18 != 0x77 {
		t.Fatalf("Word18 = 0x%x, want 0x77", f.Word18)
	}
	if f.ID != 0x0102030405060708 {
		t.Fatalf("ID = 0x%x", f.ID)
	}
	// The halves are not one identifier. Offset 8 carries the message name and offset 0xc its own
	// sequence number, so the low half of the ID is not "the varying part of an id" -- it is a
	// separate field with its own meaning.
	if f.Name != 0x05060708 {
		t.Fatalf("Name = 0x%x, want 0x05060708", f.Name)
	}
	if f.Seq != 0x01020304 {
		t.Fatalf("Seq = 0x%x, want 0x01020304", f.Seq)
	}
}
func TestParseParentFrameRejectsALengthMismatch(t *testing.T) {
	raw := frame(1, 1, 40)
	raw[4] = 0x10
	_, err := ParseParentFrame(raw, time.Now())
	if err == nil || !strings.Contains(err.Error(), "declares") {
		t.Fatalf("err = %v, want a length mismatch", err)
	}
}

func TestParseParentFrameRejectsAShortBuffer(t *testing.T) {
	if _, err := ParseParentFrame(make([]byte, 8), time.Now()); err == nil {
		t.Fatal("a sub-header buffer must not parse")
	}
}

func TestSplitParentFramesJoinsAndCuts(t *testing.T) {
	a := frame(0x11, 1, 88)
	b := frame(0x22, 2, 24)
	// Two frames in one buffer.
	got, rest, err := SplitParentFrames(append(append([]byte{}, a...), b...), parentReaderCeiling, time.Now())
	if err != nil || len(got) != 2 || len(rest) != 0 {
		t.Fatalf("coalesced: got %d rest %d err %v, want 2 and 0", len(got), len(rest), err)
	}
	// One frame split across two buffers.
	half := len(a) / 2
	got, rest, err = SplitParentFrames(a[:half], parentReaderCeiling, time.Now())
	if err != nil || len(got) != 0 || len(rest) != half {
		t.Fatalf("partial: got %d rest %d err %v, want 0 and %d", len(got), len(rest), err, half)
	}
	got, rest, err = SplitParentFrames(append(rest, a[half:]...), parentReaderCeiling, time.Now())
	if err != nil || len(got) != 1 || len(rest) != 0 {
		t.Fatalf("rejoined: got %d rest %d err %v, want 1 and 0", len(got), len(rest), err)
	}
}

func TestSplitParentFramesRejectsAnOversizedDeclaration(t *testing.T) {
	raw := frame(1, 1, 88)
	raw[4] = 0xff
	raw[5] = 0xff
	raw[6] = 0xff
	raw[7] = 0x7f
	if _, _, err := SplitParentFrames(raw, parentReaderCeiling, time.Now()); err == nil {
		t.Fatal("a 2GB declaration must not be trusted")
	}
}

func TestParentFrameDescribeNamesEveryField(t *testing.T) {
	f, err := ParseParentFrame(frame(0x4ab78011, 24, 160), time.Now())
	if err != nil {
		t.Fatalf("ParseParentFrame: %v", err)
	}
	desc := f.Describe()
	for _, want := range []string{"total=", "name=0x4ab78011", "seq=0", "w18=24", "w10=0x00140018"} {
		if !strings.Contains(desc, want) {
			t.Fatalf("Describe() = %q, missing %q", desc, want)
		}
	}
}

func TestParentFramesNoteKeepsWhatReadingSettled(t *testing.T) {
	// The note is where the two reading traps and the one non-finding live. Losing the traps invites a
	// reader that reports a channel as closed while it holds a frame, and losing the non-finding
	// invites classifying frames by length, which was already disproved twice.
	for _, want := range []string{
		"Overlapped",
		"GetOverlappedResult",
		"zero bytes",
		"silently drops",
		"ten ",
		"0x0018",
		"field for field",
		"duplicate handle values",
		// The write side of this channel is not a lever: a frame this process did not mint
		// aborts the browser that reads it, whichever shape it has.
		"fifteen of twenty-four samples",
		"kept one browser for all thirty",
		"aborts the reader",
		"ParentMintNote",
		// The header split, and the fact a name is not routable. Losing this invites treating
		// offset 8 as a message id and building routing on a value that changes per run.
		"0x194a4810",
		"0x2cbc812d",
		"0x600ee32c",
		"never something to route on",
		"leaving one unread",
		"one frame, none and none",
		// The stride, settled by the call-site copy on the reader's own ReadFile. Losing this
		// invites a loader that walks the batch by the header's second dword and desynchronises
		// after the first frame, which is exactly what the first decoder did.
		// The decode of the site's own copy, including the two readings it corrected. Losing this
		// invites calling OVERLAPPED.Internal a byte count again, which is exactly the mistake that
		// survived three rounds as "read=259".
		"shim+0x124080",
		"shim+0x123EB0",
		"ov_status/ok/count/event",
		"an OVERLAPPED, not lpNumberOfBytesRead",
		"zeroes r9 at 0x12407d",
		"OVERLAPPED.Internal, a status, not a length",
		"259, is 0x103, STATUS_PENDING",
		"still outstanding when the trampoline regains ",
		"compares GetLastError to 997",
		"OVERLAPPED.InternalHigh at +8",
		"measured 64, which ",
		"not evidence about ",
		"rules out 'nothing ever moves on this channel'",
		// The pipe-identity translation, which is what proves the two probes were never on the same
		// channel. Losing this invites reading the reader copy as evidence about the browser's pipe.
		"obj=272433 end=1",
		"restricted to this harness's own descendants",
		"only the browser as a holder",
		"rather ",
		"than on the cross-process channel",
		"never describing the same channel",
		"drawn across two different ",
		// The completion re-read, which is the only observation of that path that exists without a
		// second reader. Losing it invites reading the stale InternalHigh as a byte count again.
		"Re-reading that same OVERLAPPED at report time",
		"now_internal came back 0x103 again",
		"had still not completed seconds later",
		"cannot separate 'no bytes ever arrived on that handle' from 'the ",
		// The stride, and the two different header layouts that killed it. Losing this invites a
		// decoder that walks by the header's second dword or hard-codes 112.
		"payload length, not a stride",
		"0, 112 and 224",
		"0, 48 and 144",
		"no stride is proved",
		"carved into records by the reader",
		"nests a second 0x10 header at offset 48",
		"carved into records by the reader",
	} {
		if !strings.Contains(ParentFramesNote, want) {
			t.Fatalf("ParentFramesNote is missing %q", want)
		}
	}
}
