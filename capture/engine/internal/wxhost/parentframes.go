package wxhost

import "fmt"

// parentReaderCeiling caps how many bytes one frame may declare. Frames observed in a launch run from
// 64 to 4096 bytes; anything far above that is a desynchronised length word, and trusting it would
// mean allocating whatever a corrupt header asks for.
const parentReaderCeiling = 0x200000

// ParentFrame is one frame read from the server end of an instance's cross-process channel.
//
// The embedder side of the applet protocol is the browser's peer, so it has to read what the browser
// writes. These types describe that traffic by offset rather than by meaning: three separate attempts
// to classify frames by length or by a header word were each disproved by the next measurement, and
// ParentFramesNote documents why. A field is named for the offset it came from until something in the
// protocol says otherwise, because a name invented from one observation is how the earlier mistakes
// started - this struct once reported "size" and "flags" that turned out to be the 0x10 dword and the
// 0x14 dword, the first of which was already being printed as Word10.
type ParentFrame struct {
	// Total is the length the frame declares for itself at offset 4, which must equal len(Raw).
	Total uint32 `json:"total"`
	// Name is the dword at offset 8. On protocol traffic it is the message name - the launch
	// command's own frames carry 0x4ab78011 there - and the fixture this package parses uses the
	// same convention. On control traffic it is not stable: three runs of the same harness read
	// 0x194a4810, 0x2cbc812d and 0x600ee32c, a different value each time, which no message id
	// would be. So treat it as "the 32-bit field at offset 8": a message name when it names a
	// message, otherwise a per-run value, and never something to route on.
	Name uint32 `json:"name"`
	// Seq is the dword at offset 0xc. Across one channel's frames of one exchange it advances -
	// a drain of ten frames ran 14 through 24 - while the frames captured on the shared channel
	// all carry 13, because they are the same stage of a fresh exchange rather than a sequence.
	Seq uint32 `json:"seq"`
	// ID keeps the two as one 64-bit value for callers that only need an opaque handle on a frame.
	// Read as a whole it looks like "a constant high dword and a varying low dword", which is the
	// reading the previous version of this struct recorded; splitting the halves shows the reverse
	// is true of adjacent frames - the name repeats while the sequence advances.
	ID uint64 `json:"id"`
	// Word10 is the dword at offset 0x10. Its low word is 0x0018 in every frame from 64 through
	// 4096 bytes; the high word varies.
	Word10 uint32 `json:"word10"`
	// Word14 is the dword at offset 0x14, and Word18 the one at 0x18, which rises monotonically
	// within one channel's traffic.
	Word14 uint32 `json:"word14"`
	Word18 uint32 `json:"word18"`
	// Raw is the whole frame including its header, because a reply has to be written back byte for
	// byte until the protocol is understood well enough to synthesise one.
	Raw []byte `json:"-"`
	// Hex is Raw in lower-case hex so a transcript survives JSON.
	Hex string `json:"hex"`
}

// Describe renders one frame for a log line.
func (f ParentFrame) Describe() string {
	return fmt.Sprintf("frame total=%d name=0x%08x seq=%d w10=0x%08x w14=0x%08x w18=%d bytes=%d",
		f.Total, f.Name, f.Seq, f.Word10, f.Word14, f.Word18, len(f.Raw))
}

// ParentFramesNote records what reading the embedder side settled, and what it did not.
//
// Reading works. `capx-wxshim -mode parent-read -host-pid <pid>` finds the channel whose ends sit in
// two processes, duplicates the host's server end, and pulls a launch's worth of frames on the first
// try - ten frames, the 0x18 dword running 14 through 24, with two 128-byte frames interleaved and a
// 184-byte frame last, reproducible across runs. Those frames are queued before the launch and drained
// when they arrive, so a reader attached after `launch rv=` finds an empty queue; it has to be attached
// during the PRELAUNCH_MS gap after bring-up.
//
// Three traps are worth keeping. An overlapped handle answers a plain ReadFile with success and zero
// bytes, so a reader that trusts it sees "channel closed" on a channel holding 112 bytes; the read has
// to go through Overlapped + GetOverlappedResult. Both length fields must be checked before a frame is
// written, because the peer drops a frame whose declared length disagrees with its buffer without any
// error the writer can see - truncation and rejection look identical from outside. And a header field
// must not be given a meaning it has not earned: offsets 0x10 and 0x14 were once reported as "size"
// and "flags", which was two names for data nobody had identified.
//
// What reading did not settle is meaning. A 112-byte frame is not identifiable as the applet launch
// request: every frame from 64 through 4096 bytes carries the same header word 0x0018 at offset 0x10
// with a freely varying word beside it, and the official invitation matches this browser's ordinary
// 64-byte traffic field for field. Replaying a captured invitation does not advance the handshake
// either - answering every inbound frame rather than only the first changes nothing, because the
// duplicate handle values inside it are only valid in the process that owns them.
//
// Two fields were later split out of what used to be read as one 64-bit identifier. Offset 8 is the
// message name and offset 0xc is that channel's own sequence number, which is why adjacent frames
// looked like "a constant high dword and a varying low dword" - the reverse is true, the name repeats
// while the sequence advances. Neither name is present as a literal in any image: captured names
// 0x194a4810 and 0x2cbc812d both score zero hits across shim, flue, ilink2 and the executable, so the
// name is resolved at runtime and a transcript is the only place it can be read.
const ParentFramesNote = "the embedder has to read what the browser writes, and it can: a reader that " +
	"finds the channel whose ends sit in two processes and duplicates the host's server end pulls ten " +
	"frames on the first attempt, reproducible across runs. Those frames are queued before the launch " +
	"and drained as they arrive, so the reader has to attach during the PRELAUNCH_MS gap after " +
	"bring-up; attaching after launch rv= finds an empty queue. Two traps decide whether that reading " +
	"is honest. An overlapped handle answers a plain ReadFile with success and zero bytes, so the read " +
	"has to go through Overlapped and GetOverlappedResult or a channel holding 112 bytes reads as " +
	"closed. And both length fields have to be validated before writing, because the peer silently " +
	"drops a frame whose declared total disagrees with its buffer and truncation then looks exactly " +
	"like rejection. A third trap is naming: offsets 0x10 and 0x14 were once reported as size and " +
	"flags, which was two names for data nobody had identified. Reading did not settle meaning: every " +
	"frame from 64 through 4096 bytes carries header word 0x0018 with a free-running word beside it, " +
	"and a captured invitation matches this browser's ordinary 64-byte traffic field for field, so a " +
	"frame cannot be classified by shape, and replaying one cannot advance the handshake because its " +
	"duplicate handle values are only valid in the process that owns them. Writing into that channel " +
	"is worse than inert. With the channel located and a single frame written to the host's server " +
	"end, the generation holding the client end was gone by the first 0.6s sample and the tree then " +
	"held only short-lived replacements, fifteen of twenty-four samples with no browser at all, while " +
	"a control arm that located the same channel and wrote nothing kept one browser for all thirty " +
	"samples; the host itself stayed alive throughout, so the tree emptied because the browser died, " +
	"not because the parent did. It made no difference whether the bytes were a captured 112-byte " +
	"invitation or a 200-byte frame: a parent frame this process did not mint aborts the reader that " +
	"receives it. Minting one here is the only remaining route, along the chain in ParentMintNote. " +
	"The header is five dwords, not three plus an id: offset 8 and offset 0xc are two fields, " +
	"which reverses the constant-high/varying-low reading this note once recorded. Offset 0xc " +
	"advances across a drain of ten frames (14 through 24) yet sits at 13 on every frame captured " +
	"on the shared channel, so it is a stage marker rather than a counter. Offset 8 is a name on " +
	"protocol traffic and a per-run value on control traffic: three runs of the same harness read " +
	"0x194a4810, 0x2cbc812d and 0x600ee32c, and all three score zero hits across shim, flue, " +
	"ilink2 and the executable -- so it is never something to route on, only something to log. " +
	"One more thing the transcript settled: the browser writes on that channel without being asked. " +
	"In a run where the create-webview command never fired at all - no mgrwebview line, only the " +
	"manager launch - the tap still read a 128-byte frame on the shared end, so the parent is not " +
	"waiting for a frame it has to provoke, it is leaving one unread. That read is intermittent: " +
	"three identical runs produced one frame, none and none, so the frame appears in a narrow window " +
	"and a single run neither proves nor disproves delivery. The read path itself is where a frame is " +
	"finally visible without adding a reader: a call-site copy on shim+0x124080, the ReadFile inside " +
	"the reader family at shim+0x123EB0, records the same call the shim just made - handle, asked, " +
	"the OVERLAPPED it passed and up to 0x100 of the buffer - and it fires on every run. What that copy records is " +
	"hnd/asked/ov_status/ok/count/event, and decoding it corrected two of its own readings. The " +
	"pointer this site passes in shadow space at 0x124075 is an OVERLAPPED, not lpNumberOfBytesRead " +
	"-- ReadFile takes (h, buf, len, lpNumberOfBytesRead, lpOverlapped), the site zeroes r9 at " +
	"0x12407d, so the 4th argument is that zeroed slot and the 5th is the OVERLAPPED. Its first " +
	"qword is therefore OVERLAPPED.Internal, a status, not a length: the value reported for three " +
	"rounds as a byte count, 259, is 0x103, STATUS_PENDING. So the honest reading of this site is " +
	"that the reader submits the read and it is still outstanding when the trampoline regains " +
	"control; that is what the shim's own next instruction expects (it compares GetLastError to 997). " +
	"OVERLAPPED.InternalHigh at +8 is the transferred count and is only valid once the operation " +
	"completes, so on a pending read it holds the previous completion's number - measured 64, which " +
	"is exactly the payload length of the first record in the buffer and therefore not evidence about " +
	"this call. The buffer window is still worth printing: it carries applet-shaped records, " +
	"which is what rules out 'nothing ever moves on this channel' regardless of who reads it. " +
	"Re-reading that same OVERLAPPED at report time is how the completion path gets observed without " +
	"a second reader, and it returned the blunt answer: now_internal came back 0x103 again, so the " +
	"read submitted at the call site had still not completed seconds later, and now_high still read " +
	"the stale 64. One run cannot separate 'no bytes ever arrived on that handle' from 'the " +
	"completion was never picked up', and both would look exactly like this, which is why the " +
	"window's record still matters more than the count does. Translating that handle back to a pipe " +
	"identity settles which channel the reader is on, and it turns out to be the wrong one: the handle " +
	"reports obj=272433 end=1, and a handle-table walk restricted to this harness's own descendants " +
	"returns only the browser as a holder, so the reader sits on a pipe the browser alone owns rather " +
	"than on the cross-process channel whose far end is this process. Everything else measured here " +
	"agrees: the tap sees frames on the cross-process pipe, the reader copy sees applet-shaped records " +
	"on a private pipe, and a pending read that never completes on a pipe with no peer is the expected " +
	"outcome rather than a puzzle. The two probes were therefore never describing the same channel, and " +
	"'the shim's own reader is taking applet traffic' was a conclusion drawn across two different " +
	"objects. What remains is to make the browser's outbound pipe be the one with the harness on the " +
	"far end. " +
	"Carving is not settled by that window either, and the earlier attempt to settle it produced a " +
	"wrong answer worth keeping: the header's second dword is a payload length, not a stride, so " +
	"both off+total and off+16+total desynchronise after the first record and printed a " +
	"plausible-looking garbage header. Two captures had headers at 0, 112 and 224 and a third at " +
	"0, 48 and 144, so no stride is proved; SplitParentFrames advancing by the declared total is " +
	"only safe on a buffer that was already carved into records by the reader. Nor is the nesting " +
	"understood: the record at offset 0 nests a second 0x10 header at offset 48, so a record is not " +
	"a flat header plus payload and a decoder must not assume it is."
