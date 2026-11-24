package wxshim

import (
	"encoding/binary"
	"strings"
	"testing"
	"time"
)

// buildFrame assembles a frame the way the platform channel lays one out: header length, total
// length, then the 8-byte message-name hash and the payload header.
func buildFrame(name uint64, size, flags uint32, payload int) []byte {
	total := mojoFrameHeader + payload
	raw := make([]byte, total)
	binary.LittleEndian.PutUint32(raw[0:4], mojoFrameHeader)
	binary.LittleEndian.PutUint32(raw[4:8], uint32(total))
	binary.LittleEndian.PutUint64(raw[8:16], name)
	if total >= 24 {
		binary.LittleEndian.PutUint32(raw[16:20], size)
		binary.LittleEndian.PutUint32(raw[20:24], flags)
	}
	return raw
}

func TestParseParentFrameReadsTheHeaderTheReceiverTrusts(t *testing.T) {
	raw := buildFrame(0x1234567890abcdef, 0x70, 0x1, 96)
	at := time.Unix(1000, 0)
	f, err := ParseParentFrame(raw, at)
	if err != nil {
		t.Fatalf("ParseParentFrame: %v", err)
	}
	if f.Total != uint32(len(raw)) {
		t.Fatalf("Total = %d, want %d", f.Total, len(raw))
	}
	if f.Name != 0x1234567890abcdef {
		t.Fatalf("Name = 0x%x", f.Name)
	}
	if f.Size != 0x70 || f.Flags != 0x1 {
		t.Fatalf("Size = %d Flags = %d", f.Size, f.Flags)
	}
	if !f.At.Equal(at) {
		t.Fatalf("At = %v, want %v", f.At, at)
	}
	// The frame must be copied: the caller reuses its read buffer on the next poll, and a decoder
	// that aliases it hands out frames whose bytes change underneath the handler.
	raw[16] = 0xff
	if f.Raw[16] == 0xff {
		t.Fatal("Raw aliases the caller's buffer")
	}
}

func TestParseParentFrameRejectsALengthMismatch(t *testing.T) {
	// A frame whose declared total disagrees with what arrived is what a partial read looks like.
	// Receivers drop those silently, so the decoder has to reject rather than pass a short payload
	// up to a handler that would then parse beyond it.
	raw := buildFrame(0x1, 0x10, 0, 32)
	binary.LittleEndian.PutUint32(raw[4:8], uint32(len(raw)+64))
	if _, err := ParseParentFrame(raw, time.Now()); err == nil {
		t.Fatal("ParseParentFrame accepted a frame that declares more bytes than it carries")
	} else if !strings.Contains(err.Error(), "declares") {
		t.Fatalf("unexpected error text: %v", err)
	}
}

func TestParseParentFrameRejectsAShortFrame(t *testing.T) {
	if _, err := ParseParentFrame([]byte{1, 2, 3}, time.Now()); err == nil {
		t.Fatal("ParseParentFrame accepted a frame shorter than its header")
	}
}

func TestParseParentFrameToleratesAHeaderOnlyFrame(t *testing.T) {
	// The greeting the channel exchanges first is exactly one header: 16 bytes, no payload header.
	// Rejecting it would make the reader give up before the first request ever arrives.
	raw := buildFrame(0, 0, 0, 0)
	if len(raw) != mojoFrameHeader {
		t.Fatalf("test frame is %d bytes, want %d", len(raw), mojoFrameHeader)
	}
	f, err := ParseParentFrame(raw, time.Now())
	if err != nil {
		t.Fatalf("ParseParentFrame: %v", err)
	}
	if f.Size != 0 || f.Flags != 0 {
		t.Fatalf("header-only frame reported Size = %d Flags = %d", f.Size, f.Flags)
	}
}

func TestParentFrameDescribeNamesEveryField(t *testing.T) {
	raw := buildFrame(0xdeadbeef, 0x40, 0x2, 64)
	f, err := ParseParentFrame(raw, time.Now())
	if err != nil {
		t.Fatalf("ParseParentFrame: %v", err)
	}
	desc := f.Describe()
	for _, want := range []string{"total=", "name=0x00000000deadbeef", "size=64", "flags=0x2"} {
		if !strings.Contains(desc, want) {
			t.Fatalf("Describe() = %q, missing %q", desc, want)
		}
	}
}

func TestParentReaderNoteKeepsTheReaderFinding(t *testing.T) {
	// The note is the only place the reasoning survives in the repository; if these anchors are
	// dropped the next reader of this file will assume the shim already consumes the channel.
	for _, want := range []string{
		"0x124190",
		"0x123610",
		"0x4E4098",
		"readAvail=112",
		"ReadFile IAT",
		"mojo node",
	} {
		if !strings.Contains(ParentReaderNote, want) {
			t.Fatalf("ParentReaderNote is missing %q", want)
		}
	}
	if ParentReaderNoteUnsupported == "" {
		t.Fatal("ParentReaderNoteUnsupported is empty")
	}
}

func TestParentMintNoteRecordsTheAnswerAllMeasurement(t *testing.T) {
	// Answering every frame instead of only the first is the experiment that separates "the parent is
	// too slow" from "the captured answer was refused". The result has to survive in the note, because
	// otherwise the next attempt replays the frame again and waits for a second inbound frame that
	// never comes.
	for _, want := range []string{
		"0x21F5A0",
		"0x209520",
		"0x11FEF0",
		"answering every inbound frame",
		"one 80-byte frame in",
		"permanent silence",
		// The piecemeal attempt is recorded too: calling CreateChannel, the endpoint filler and the
		// serializer one at a time fails in three different-looking ways, and the only durable fix is
		// to call the shipped sequence as one function and neutralise its spawn step.
		"shim+0x208E30 succeeds",
		"write cursor at +0x30 stays zero",
		"PartitionAlloc heap",
		"all-zero fbstring is not empty",
		"shim+0x17F7B0 (its spawn step) is the only part worth neutralising",
		// The call-site counts are recorded too, because they are what turned the pieces of this
		// note from inference into measurement.
		"mint-mkinv once each and never reaches mint-wrap",
		"the fresh state has a zero cursor",
		"Stubbing the serializer out moves the death past every remaining step",
		// Reading one level deeper showed what the helper at 0x1F5A00 actually is, and that the gate
		// every caller passes through is a module global with no writer, which is why the difference
		// between the shipped client and our call has to be the string shape and not the gate.
		"it is not an fbstring assignment but a string utility",
		"shim+0x5CCC88 that has no writer anywhere in the image",
		"every failure lands on the same ud2 at 0x1F61F7",
		"byte reads zero in both hosts",
		"so that path is not what distinguishes them either",
		// Bypassing the gate made the crash move rather than disappear, which is what says the guard
		// computes a length the copy depends on.
		"exit code moves from a 0xC0000005 access violation to a 0xC0000409 stack cookie",
		"each taken once and the release never",
		"computes the length the copy consumes",
		// The helper's callers were counted, which settles that it is shipped code doing its normal
		// job and that our synthesized call is the odd one out.
		"counting the callers of the same helper shows InitCore itself",
		"at 0x21ECAC and 0x21ED30 inside 0x21E720",
		"the literal-plus-length pair in rdx",
		"our synthesized call is the only caller whose inputs came from somewhere else",
		"reach 0x21E720 with a proxy it can own instead of reproducing its middle",
	} {
		if !strings.Contains(ParentMintNote, want) {
			t.Fatalf("ParentMintNote is missing %q", want)
		}
	}
}

func TestParentChannelNoteRecordsWhereTheFrameLands(t *testing.T) {
	// The handle enumeration is the only measurement that shows the frame is already ours to read.
	// The note also has to keep the prefix-stripping correction, because the earlier claim that this
	// pipe was an in-process pair came from comparing a device path against a bare name and was
	// believed for a round.
	for _, want := range []string{
		"112 bytes the same millisecond launch returns",
		"hits=0",
		"once the ",
		"prefix is stripped",
		// The live enumeration is what actually pinned the ownership down, so the note has to
		// carry the two ends it found rather than the handle-table reasoning that preceded it.
		"h=0x344 end=1",
		"h=0x388 end=0",
		// Two readings were published and then retired; the note keeps the numbers that retired
		// them so the next reader does not re-run the same experiment.
		"reads=8 writes=19",
		"information length zero",
		// One instance, not a same-named second object.
		"cur=1 max=1",
		// Queue depth is what decides it, and by the first sample after launch it is empty on
		// both ends - the frame was consumed.
		"avail=0 on both",
		"LAUNCH-AT t=12.139s",
		"delivery is not the defect",
	} {
		if !strings.Contains(ParentChannelNote, want) {
			t.Fatalf("ParentChannelNote is missing %q", want)
		}
	}
	for _, unwanted := range []string{
		"both of its ends in the host process",
		"unreadable by the browser",
		// Three readings that were retired and must not come back.
		"never registered with the browser",
		"never services the handle",
		"A name is a string, not a pipe identity",
	} {
		if strings.Contains(ParentChannelNote, unwanted) {
			t.Fatalf("ParentChannelNote still claims %q", unwanted)
		}
	}
}

func TestParentChannelReadingNoteKeepsTheOverlappedTrap(t *testing.T) {
	// This cost a whole round: the reader had the right handle and the right channel, and still
	// reported nothing, because a synchronous read on an overlapped pipe answers "success, 0 bytes".
	// Anyone who removes the overlapped path will see the empty frame list come back.
	for _, want := range []string{
		"overlapped handle reads synchronously as success with zero bytes",
		"FILE_FLAG_OVERLAPPED",
		"ERROR_INVALID_PARAMETER",
		"10 frames",
	} {
		if !strings.Contains(ParentChannelReadingNote, want) {
			t.Fatalf("ParentChannelReadingNote is missing %q", want)
		}
	}
}

func TestBodyNoteKeepsTheFailedDiscrimination(t *testing.T) {
	// Four rounds classified frames by length and by header field; both failed on the bytes. The note
	// has to keep the actual numbers, otherwise the next attempt repeats the experiment.
	for _, want := range []string{
		"0x10 == 0x0018",
		"0x12",
		"1, 3, 20, 22, 33",
		"64 to 4096",
		"112-byte frame",
	} {
		if !strings.Contains(BodyNote, want) {
			t.Fatalf("BodyNote is missing %q", want)
		}
	}
}

func TestDecodeBodyReadsTheFourComparisonFields(t *testing.T) {
	raw := make([]byte, 0x40)
	binary.LittleEndian.PutUint32(raw[4:8], uint32(len(raw)))
	binary.LittleEndian.PutUint32(raw[0x10:0x14], 0x140018)
	binary.LittleEndian.PutUint32(raw[0x18:0x1c], 0x25)
	binary.LittleEndian.PutUint32(raw[0x28:0x2c], 0x48)
	binary.LittleEndian.PutUint32(raw[0x30:0x34], 0x33)
	f, err := ParseParentFrame(raw, time.Now())
	if err != nil {
		t.Fatalf("ParseParentFrame: %v", err)
	}
	if f.Body.Word10 != 0x140018 || f.Body.Seq != 0x25 || f.Body.A28 != 0x48 || f.Body.A30 != 0x33 {
		t.Fatalf("Body = %+v", f.Body)
	}
}

func TestDecodeBodyLeavesShortFramesAtZero(t *testing.T) {
	// A 20-byte frame carries the 0x10 word but nothing past it; reading past the end would panic and
	// failing the frame would drop the greeting. Zero is the honest answer for fields that are absent.
	raw := make([]byte, 0x14)
	binary.LittleEndian.PutUint32(raw[4:8], uint32(len(raw)))
	binary.LittleEndian.PutUint32(raw[0x10:0x14], 0x0018)
	f, err := ParseParentFrame(raw, time.Now())
	if err != nil {
		t.Fatalf("ParseParentFrame: %v", err)
	}
	if f.Body.Word10 != 0x0018 {
		t.Fatalf("Word10 = 0x%x", f.Body.Word10)
	}
	if f.Body.Seq != 0 || f.Body.A28 != 0 || f.Body.A30 != 0 {
		t.Fatalf("fields past the frame should be zero, got %+v", f.Body)
	}
}

func TestNoParentChannelIsDistinct(t *testing.T) {
	if ErrNoParentChannel == nil {
		t.Fatal("ErrNoParentChannel is nil")
	}
	if !strings.Contains(ErrNoParentChannel.Error(), "parent channel") {
		t.Fatalf("unexpected error text: %v", ErrNoParentChannel)
	}
}
