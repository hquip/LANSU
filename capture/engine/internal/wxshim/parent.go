package wxshim

import (
	"encoding/binary"
	"errors"
	"fmt"
	"time"
)

// The parent side of the applet protocol, which the shipped embedder implements and our host does
// not.
//
// Everything up to this point is measured, not guessed. The browser accepts the launch command
// (message id 0x4AB78011), runs its handler, was let through the emit gate at flue+0x264E0F9, and
// then writes frames out on a mojo channel whose other end the shim created inside our process.
//
// The shim never reads them in the harness. ReadFile appears six times in the whole module; the only
// place that could serve this pipe is the loop at shim+0x124190, and the std::function that would run
// it is built by shim+0x123610 - a vtable slot (shim+0x4E4098 slot 11) with no static caller, no lea
// and no absolute pointer anywhere in the image, so it can only come from a runtime writer that never
// runs in our process. The consequence is directly observable: the harness's ReadFile IAT slot is
// never entered. (The Go host is not in that state - wxhost's mojoChannel does read the server end -
// but it only records what arrives, so the protocol stalls one step later for the same reason.)
//
// What the frames mean is NOT decided by this file. An earlier round concluded "the 112-byte frame is
// the applet launch request" from its length alone, and a later round tried the next guess - that it is
// an invitation, told apart by the 0x10 / 0x12 / 0x28 words. Recording every frame the browser emits
// with the gate patched killed both guesses: 64-, 80-, 88-, 112-, 128-, 192-, 200-, 312-byte frames
// all carry 0x10 == 0x0018 followed by a counter that walks 1, 3, 20, 22, 33, and the official
// client's captured invitation matches this browser's ordinary 64-byte messages on every one of those
// words. So neither length nor any header field separates the two kinds, and BodyNote keeps the raw
// numbers next to the fields so nobody re-runs that experiment.
//
// Therefore the missing half is not a frame reader and not a routing bug, a guard, a gate, a session or
// a timing problem. It is the mojo node the protocol expects on this end: it must speak the node
// handshake (accept an invitation, adopt the handles that arrive with it, answer with its own) and only
// then does applet interface traffic mean anything. This file supplies the frame carving and the field
// decoding that layer needs; the node itself is the layer above and deliberately not attempted here,
// because guessing a node protocol from frame shapes is exactly the mistake the last four rounds made.
const ParentReaderNote = "the applet protocol's parent half is a mojo node, not just a reader: after " +
	"the launch command the browser writes frames out and, in the harness, nothing reads them (the " +
	"ReadFile IAT slot is never entered, so the 112 bytes sit at readAvail=112 for the browser's " +
	"whole lifetime; the only candidate loop at shim+0x124190 is installed by shim+0x123610, " +
	"vtable shim+0x4E4098 slot 11, which has no static reference in the image). Reading and decoding " +
	"those frames is only the first piece; what the frames mean cannot be derived from them, because " +
	"every frame from 64 to 4096 bytes shares the same 0x10 / 0x12 / 0x18 head and the official " +
	"client's invitation matches this browser's ordinary messages field for field. The layer that is " +
	"actually missing is the mojo node that answers the handshake."

// ParentReaderNoteUnsupported explains why the reader is absent off Windows.
const ParentReaderNoteUnsupported = "the applet protocol's parent reader consumes a Windows named " +
	"pipe; elsewhere there is no host channel to read and nothing to hand frames to."

// ParentMintNote records why the parent side cannot be built by replaying a captured frame, and where
// the real one has to come from.
//
// Replaying a captured frame is not obviously useless, and one measurement makes it look useful: the
// host consumes a well-formed frame and writes a reply. The channel layer of wxhost leans on that. But
// a reply is not progress. The 112-byte frame Weixin.exe writes carries duplicated handle values, and a
// handle value means something only in the process that owns the handle. A browser that receives the
// captured bytes tries to adopt handles it was never given; the adoption fails, and the handshake stops
// one step later than it would have with no answer at all. That is why the frame has to be minted here.
//
// The reason the capture is still worth keeping is that the layout is what our own shim would emit -
// the bytes are right, only the handle values inside are borrowed.
//
// The shim already contains the machinery, and the call chain is recorded here because it took several
// rounds to read out of InitCore:
//
//	WmpfRuntimeProxy::InitCore shim+0x21E720
//	  -> shim+0x21F5A0              build channel and mint the invitation
//	       shim+0x208E30            mojo CreateChannel (platform channel + message pipe)
//	       shim+0x1CBA30            channel endpoint state
//	       shim+0x209520            serialize the invitation (this is what produces the frame)
//	       shim+0x1F0660            wrap the platform handle for serialization
//	       shim+0x17F7B0            start the peer: command line, CreateProcessW
//	       new(0x18) + shim+0x1BFB00  the endpoint object stored at proxy+0xa8
//	  -> CreateProcessW with --mojo-platform-channel-handle=<the handle 0x21F5A0 produced>
//
// A second builder with the same shape exists at shim+0x11FEF0 (CreateChannel, two new(0xa8) endpoint
// objects through shim+0x11FCA0); it was called in isolation in earlier rounds and produced zero
// children, which is what a channel builder looks like when nothing drives the peer afterwards.
//
// So the parent half is not a frame reader with an answer table. It is: let the shim mint an invitation
// for this process (0x21F5A0, or 0x11FEF0 when only the channel is wanted), hand the platform end to
// the child, and then keep reading - which is what ParentReader does. Until the invitation comes from
// this process, no amount of correct frame parsing can advance the handshake.
const ParentMintNote = "a replayed invitation gets consumed and answered, but cannot advance the " +
	"handshake: its duplicated handle values are only valid in the process that owns them, so the " +
	"browser tries to adopt handles it never received and stops one step later than it would have with " +
	"no answer. The invitation has to be minted in our own process, and the shim can do it: InitCore " +
	"(shim+0x21E720) calls shim+0x21F5A0, which runs shim+0x208E30 (mojo CreateChannel), " +
	"shim+0x209520 (serialize invitation), shim+0x17F7B0 (start the peer) and stores the endpoint at " +
	"proxy+0xa8. shim+0x11FEF0 is the same builder without the spawn; calling it alone produces no " +
	"child, which is what a channel builder looks like when nothing drives the peer. Measurement " +
	"that settles it: answering only the first inbound frame and answering every inbound frame give " +
	"the same result, one 80-byte frame in and then permanent silence with the channel still open. " +
	"If the browser were waiting for the parent to keep pace, answering each frame would elicit more " +
	"frames; it elicits none, so the captured answer was refused rather than merely too late. " +
	"Building the frame by calling the pieces separately does not work either, and the failures are " +
	"worth recording because each one looks like a different problem: shim+0x208E30 succeeds and " +
	"returns two real handles in the channel struct at +0x8 and +0x18; shim+0x1CBA30 succeeds but " +
	"leaves the handle vector empty, parking the inline area at +0x80 while the write cursor at " +
	"+0x30 stays zero, and the serializer's push at 0x208D2E then writes through a null cursor; " +
	"giving +0x30 and +0x38 real values fixes that and moves the death into the serializer body " +
	"itself. The serializer writes into an fbstring whose storage must come from the shim's own " +
	"PartitionAlloc heap - a ctypes buffer lands outside every pool and the release dereferences " +
	"junk - and an all-zero fbstring is not empty: folly reads +0x17 as the category, so zero means " +
	"the 23 inline bytes are all content. The lesson is that the shipped sequence has to be called " +
	"as one function with its own intermediates, which is why shim+0x21F5A0 is the entry and " +
	"shim+0x17F7B0 (its spawn step) is the only part worth neutralising. Counting its own call " +
	"sites from outside the process is what turned that from a guess into a measurement: the " +
	"sequence takes mint-mkchan, mint-mkstate and mint-mkinv once each and never reaches mint-wrap, " +
	"so the death is inside the serializer; counting one level further shows the serializer taking " +
	"its grow branch (the fresh state has a zero cursor, so 0x208D1F jumps to 0x208DF3, reloads the " +
	"pre-grow cursor and skips only the handle push), then rendering the number, concatenating the " +
	"'mojo-platform-channel-handle' literal at 0x4FFA10, assigning the result into the caller's " +
	"fbstring and returning without releasing anything. Stubbing the serializer out moves the death " +
	"past every remaining step of the sequence, which proves the sequence body and the stubbed spawn " +
	"are sound and leaves exactly two faults to fix: the serializer's output, and whatever the tail " +
	"after mint-pipe2 faults on once it runs for real. Reading one level deeper corrects what the " +
	"helper at shim+0x1F5A00 is: it is not an fbstring assignment but a string utility that parses a " +
	"pair, concatenates two strings, then strips a leading '-' or '/' before copying - and its guard " +
	"chain is gated by a module global at shim+0x5CCC88 that has no writer anywhere in the image " +
	"(four reads, zero writes), so the guards always run and every failure lands on the same ud2 at " +
	"0x1F61F7. That byte reads zero in both hosts, so the difference between the shipped client and " +
	"our call is not the gate: it is the shape of the strings handed in. The same globals also put " +
	"shim+0x5CCC80 at zero in both hosts, which is the switch that decides whether the tail takes " +
	"the 0x1F5D55 branch, so that path is not what distinguishes them either. Writing 3 into that " +
	"gate byte makes the guards skip, and the exit code moves from a 0xC0000005 access violation to a " +
	"0xC0000409 stack cookie abort, so execution now reaches the buffer the tail allocates and writes " +
	"past it: counting the four calls after the join shows the memcpy, the std::string build and the " +
	"text builder each taken once and the release never, which is the shape of a copy that runs off " +
	"the end of a length the guard would have computed. The guard is therefore not incidental - it " +
	"computes the length the copy consumes - and a caller that skips it trades a clean failure for a " +
	"cookie abort, which is why the remaining route is the shipped entry point and not a bypass. " +
	"Where that entry point is, is now measured rather than assumed: counting the callers of the " +
	"same helper shows InitCore itself, at 0x21ECAC and 0x21ED30 inside 0x21E720, calling it with " +
	"the identical three-argument shape - output fbstring in rcx, the literal-plus-length pair in " +
	"rdx, the assembled value pair in r8 - once for helper-handle-value at 0x4EEBE0 and once for " +
	"the platform handle. So the helper is not broken and not unused: it is the shipped code's own " +
	"way of building exactly these two strings, and our synthesized call is the only caller whose " +
	"inputs came from somewhere else. That is why the fix is to reach 0x21E720 with a proxy it can " +
	"own instead of reproducing its middle."

// ParentChannelNote records which handle the launch frame actually lands on, because for several
// rounds the answer to "did the parent read it" was measured on the wrong pipe.
//
// A run that enumerates every named-pipe handle the host owns, before and after launch, settles it:
//
//	pre-launch  4 pipes   solo-<pid>-<ms> {server, client} and one mojo pair {server, client}
//	post-launch 6 pipes   the same two pairs plus one more server end, and one new mojo pair
//	                      named mojo.<browser-pid>.<instance>.<random>
//	LATE h=0x3bc got=112  head=1000000070000000…18001400…48000000…19000000…
//
// The 112-byte launch frame is read by a handle that the host itself owns, and the shim's own
// ReadFile IAT stays at hits=0 for the whole run: the bytes are available to us at the very moment
// launch returns, one millisecond later. So the parent reader is not blocked on the browser - it is
// blocked on nobody calling it.
//
// The second fact was misread for a while and the correction matters: the pipe the launch frame is
// written to is NOT an in-process pair. Printing the harness's own write target from its IAT trace and
// the name the reader attaches to inside one run, then comparing them after stripping the
// \Device\NamedPipe\LOCAL\ prefix, gives one string:
//
//	harness wrote to : mojo.22772.37948.15281250357899029763
//	reader attached  : mojo.22772.37948.15281250357899029763  server(pid=22772 h=0x330)
//	                                                          client(pid=6836  h=0x3c0)
//
// So the channel is cross-process (host server, browser client), the browser does read the launch
// frame, and the earlier "both ends in the host" reading came from comparing a full device path
// against a bare name - a mismatch that reads as "different pipe" while the names are in fact equal.
// What the timestamps then show is the real defect: in that same run, frames 1-8 were already queued
// before launch and drained at once, and after the launch write no frame arrives within 14 seconds.
// The enumeration was then repeated against the live pipe instead of against the host's own handle
// table, and it settles the ownership question outright. Scanning every handle table entry for the
// exact name the host reports writing to, taken while the host was still running, finds two ends and
// only two:
//
//	pid=38712 role=host     h=0x344 avail=0 quota=0 state=3 end=1
//	pid=7900  role=browser  h=0x388 avail=0 quota=0 state=3 end=0
//
// So the launch frame does land on a cross-process channel whose client end the browser holds, and
// the earlier "both ends in the host" reading was a prefix-comparison mistake, not a fact. But this
// also narrows the defect rather than clearing it: the same run had four browser processes alive at
// once, and the pipeline only ever delivers the frame to whichever generation inherited that handle
// at bring-up time. A browser generation that replaced it can hold the same pipe name with a
// different handle and still never see the bytes, which is indistinguishable from "the browser read
// it and ignored it" unless the holder pid is checked against the generation that wrote during
// bring-up. That check is what the note below records as still missing.
// Counting reads on the pipe is not enough, and two conclusions had to be withdrawn here.
//
// First withdrawal: reading NtReadFile and NtWriteFile per pipe, in order, looked like it proved the
// bytes were invisible to the browser. On the launch pipe it shows reads=8 writes=19 - an 80-byte
// greeting at 5.775s, dozens of frames through 6.65s, and five 112-byte frames at the instant launch
// returns - while every read there reports want=4096 info=0. That was read as "read but saw nothing".
// It is not: NtReadFile on an overlapped handle returns STATUS_PENDING and leaves Information at zero
// in the caller's IO_STATUS_BLOCK, and the transferred length only appears when the completion is
// dequeued from the port. "want=4096 info=0" is what a healthy overlapped read looks like, so the
// counter never measured what it was taken to measure.
//
// Second withdrawal: the remaining explanation was that the host's server end and the browser's client
// end belonged to different pipe instances that merely share a name. FILE_PIPE_LOCAL_INFORMATION answers
// that directly, and both ends report cur=1 max=1 - one instance, one object, two ends. There is no
// second object to be fooled by.
//
// What actually decides delivery is queue depth. Polling ReadDataAvailable on both ends at 20ms shows:
//
//	LAUNCH-AT t=12.139s
//	  pid=22120 end=1 avail=0 cur=1  |  pid=11844 end=0 avail=0 cur=1     (first sample, t=12.678s)
//
// By the first sample after launch the queue is already empty on both ends. The frame was therefore
// consumed, not stranded - and the host does not read its own server end (its ReadFile IAT stays at
// hits=0), so the consumer is the browser's client end. That retires every "the frame is going
// nowhere" reading; the defect is what the browser does after consuming it, which is where the mojo
// node in ParentReaderNote comes in.
const ParentChannelNote = "the launch frame is already readable by the host: enumerating its named " +
	"pipes after launch finds a handle that yields 112 bytes the same millisecond launch returns " +
	"(head 1000000070000000…18001400…), while the shim's own ReadFile IAT stays at hits=0. So the " +
	"parent reader is not waiting on the browser, it is waiting on being called. The channel is also " +
	"a genuine cross-process one, not an in-process pair: the write target printed by the host's IAT " +
	"trace and the name the reader attaches to are the same string once the " +
	"\\Device\\NamedPipe\\LOCAL\\ prefix is stripped, with the server end in the host and the client " +
	"end in the browser. Enumerating the live pipe by that exact name while the host still runs finds " +
	"exactly those two ends (host h=0x344 end=1, browser h=0x388 end=0). Instrumenting every " +
	"generation and sampling holders at launch shows the holder is the session owner, with an armed " +
	"write hook and 106 frames already written. Two further readings were withdrawn after they were " +
	"published. Per-pipe read/write tracing shows reads=8 writes=19 on that very pipe, and its reads " +
	"report information length zero - but that is what an overlapped read returns at submission time, " +
	"not a read that saw nothing, so the counter never measured consumption. And the two ends report " +
	"cur=1 max=1, i.e. one pipe instance, so the earlier idea that a same-named second object hid the " +
	"bytes is dead as well. What settles it is queue depth: polling ReadDataAvailable on both ends at " +
	"20ms finds avail=0 on both by the first sample after launch (LAUNCH-AT t=12.139s, first sample " +
	"t=12.678s). The frame was consumed, and the host never reads its own server end, so the consumer " +
	"is the browser's client end - delivery is not the defect."

// The trap that kept a correct reader returning nothing.
//
//	An overlapped handle reads synchronously as "success, zero bytes": the host's platform channel
//	is created with FILE_FLAG_OVERLAPPED and a duplicated handle keeps that flag, so the plain
//	windows.ReadFile call the reader started with never blocked and never failed - it reported an
//	empty read on a channel that had 112 bytes waiting. Every attempt that treated the zero as a
//	closed channel therefore looked exactly like a host with no traffic. The fix is to issue the read
//	as an overlapped operation and wait on its event, falling back to the plain call only when the
//	handle answers ERROR_INVALID_PARAMETER; measured against a live host that turns the previous
//	empty frame list into ten frames in one window.
const ParentChannelReadingNote = "an overlapped handle reads synchronously as success with zero bytes: " +
	"the host creates the channel with FILE_FLAG_OVERLAPPED and a duplicated handle keeps the flag, so a " +
	"plain ReadFile on its server end returns an empty read on a channel that has a frame waiting; " +
	"issuing the read overlapped and waiting on its event is what makes frames appear (measured 10 " +
	"frames in one window where the synchronous read reported none), and a handle that refuses the " +
	"overlapped form answers ERROR_INVALID_PARAMETER and falls back to the plain call."

// ErrNoParentChannel reports that the host has no platform channel to read. The host creates one in
// bring-up (shim+0x35D540 via CreateMessagePipe) and the browser inherits the other end, so a nil
// channel means bring-up has not run rather than that the protocol is absent.
var ErrNoParentChannel = errors.New("wxshim: parent channel is not established")

// ErrChannelClosed reports that the peer closed the channel while a frame was expected. It is a
// sentinel rather than a formatted message because callers retry on it: a host whose browser is
// still starting up sees this on every quiet iteration, and "not yet" must not be mistaken for "the
// reader is broken".
var ErrChannelClosed = errors.New("wxshim: channel closed while reading a frame")

// mojoFrameHeader is the fixed part of every platform-channel frame. The first dword is the header
// length and the second is the total frame length, which receivers allocate by; a frame whose two
// disagree is dropped silently and its bytes vanish, so the reader validates before handing
// anything on.
const mojoFrameHeader = 16

// hexEncode renders bytes the way a manifest is recorded elsewhere in this package: bare lowercase
// hex, no prefix. It is spelled out rather than calling encoding/hex because this package already has
// a function named hex and the import would collide with it.
func hexEncode(raw []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(raw)*2)
	for i, b := range raw {
		out[i*2] = digits[b>>4]
		out[i*2+1] = digits[b&0x0f]
	}
	return string(out)
}

// ParentFrame is one complete frame lifted off the platform channel.
type ParentFrame struct {
	// Raw is the whole frame, header included.
	Raw []byte `json:"-"`
	// Hex is Raw rendered for JSON consumers. The CLI prints frames and a base64 Raw field would be
	// unreadable in a report that exists to be compared against a hexdump.
	Hex string `json:"hex,omitempty"`
	// Total is the length the frame declares for itself.
	Total uint32 `json:"total"`
	// Name is the 8 bytes at offset 8 read as one value, which is what identifies the interface the
	// frame carries. The eight bytes are two dwords, not one identifier: the low half is the message
	// name (the launch command's frames carry 0x4ab78011) and the high half is a counter that
	// advances across a channel's frames. On control traffic the low half is not even stable - three
	// runs of the same host read 0x194a4810, 0x2cbc812d and 0x600ee32c - so it is worth logging and
	// never worth routing on.
	Name uint64 `json:"name"`
	// NameWord and SeqWord are the two halves of Name, split so a reader does not have to mask.
	NameWord uint32 `json:"name_word"`
	SeqWord  uint32 `json:"seq_word"`
	// Size and Flags come from the payload header at offset 16.
	Size  uint32 `json:"size"`
	Flags uint32 `json:"flags"`
	// Body holds the four fields past the common header that every observed frame carries. They are
	// decoded and named only so a reader can compare frames against each other; see BodyNote for why
	// they do NOT identify the frame's role.
	Body ParentBody `json:"body"`
	// At is when the reader observed the frame complete.
	At time.Time `json:"at"`
}

// ParentBody is the part of a platform-channel frame that follows the 24-byte common header.
//
// BodyNote: these fields are recorded because four separate rounds tried to tell an invitation from
// an ordinary interface message by shape, and every attempt failed on the bytes:
//
//	every observed frame, 64 through 4096 bytes, has 0x10 == 0x0018 (24)
//	the second word at 0x12 varies freely: 1, 3, 20, 22, 33 ... across both kinds
//	the 0x18 word is a sequence that increments by one per frame on a channel
//	0x28 and 0x30 hold small counts that also vary freely
//
// The official client's own captured invitation and this browser's 64-byte messages therefore agree
// on every one of these fields. So neither the frame length nor any header field separates the two,
// and the earlier claim "the 112-byte frame is the applet launch request" is unsupported: 112 is
// simply the length that class of frame happens to have. Building a parent side from the real protocol
// is required; guessing it from these bytes is not possible.
type ParentBody struct {
	// Word10 is the dword at 0x10 (observed 0x0018 on every frame).
	Word10 uint32 `json:"w10"`
	// Seq is the dword at 0x18, which increments per frame on a channel.
	Seq uint32 `json:"seq"`
	// A28 and A30 are the dwords at 0x28 and 0x30.
	A28 uint32 `json:"a28"`
	A30 uint32 `json:"a30"`
}

// BodyNote spells out the failed discrimination. It lives next to the fields it describes because a
// future reader will otherwise try the same shape comparison again.
const BodyNote = "no header field distinguishes an invitation from an ordinary interface message: " +
	"every observed frame from 64 to 4096 bytes has 0x10 == 0x0018, the word at 0x12 varies freely " +
	"(1, 3, 20, 22, 33), and the official invitation matches this browser's 64-byte messages on all " +
	"of them, so frame length alone cannot make the 112-byte frame the applet request."

// Describe renders the fields a handler needs to decide what the frame is.
func (f ParentFrame) Describe() string {
	return fmt.Sprintf("frame total=%d name=0x%016x name_word=0x%08x seq_word=%d size=%d flags=0x%x bytes=%d w10=0x%04x seq=%d a28=%d a30=%d",
		f.Total, f.Name, f.NameWord, f.SeqWord, f.Size, f.Flags, len(f.Raw), f.Body.Word10, f.Body.Seq, f.Body.A28, f.Body.A30)
}

// ParseParentFrame validates and decodes a frame that has already been read.
//
// Kept separate from the read so the decoder can be tested without a live channel: the two length
// fields are the only thing a receiver actually trusts, and getting them wrong looks like a protocol
// refusal rather than a parse bug.
func ParseParentFrame(raw []byte, at time.Time) (ParentFrame, error) {
	if len(raw) < mojoFrameHeader {
		return ParentFrame{}, fmt.Errorf("wxshim: frame is %d bytes, need at least %d",
			len(raw), mojoFrameHeader)
	}
	total := binary.LittleEndian.Uint32(raw[4:8])
	if int(total) != len(raw) {
		return ParentFrame{}, fmt.Errorf("wxshim: frame declares %d bytes but carries %d",
			total, len(raw))
	}
	f := ParentFrame{
		Raw:      append([]byte(nil), raw...),
		Hex:      hexEncode(raw),
		Total:    total,
		Name:     binary.LittleEndian.Uint64(raw[8:16]),
		NameWord: binary.LittleEndian.Uint32(raw[8:12]),
		SeqWord:  binary.LittleEndian.Uint32(raw[12:16]),
		At:       at,
	}
	if len(raw) >= 24 {
		f.Size = binary.LittleEndian.Uint32(raw[16:20])
		f.Flags = binary.LittleEndian.Uint32(raw[20:24])
	}
	f.Body = decodeBody(raw)
	return f, nil
}

// decodeBody lifts the four comparison fields when the frame is long enough to carry them. A short
// frame leaves them zero rather than failing, because the greeting and the header-only frames that
// open a channel are legitimate traffic.
func decodeBody(raw []byte) ParentBody {
	var b ParentBody
	if len(raw) >= 0x14 {
		b.Word10 = binary.LittleEndian.Uint32(raw[0x10:0x14])
	}
	if len(raw) >= 0x1c {
		b.Seq = binary.LittleEndian.Uint32(raw[0x18:0x1c])
	}
	if len(raw) >= 0x2c {
		b.A28 = binary.LittleEndian.Uint32(raw[0x28:0x2c])
	}
	if len(raw) >= 0x34 {
		b.A30 = binary.LittleEndian.Uint32(raw[0x30:0x34])
	}
	return b
}
