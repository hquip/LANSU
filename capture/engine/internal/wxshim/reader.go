package wxshim

// The embedder-side pipe reader inside wmpf_host_export_x64.dll.
//
// This file records what a live host actually contains, because three earlier
// conclusions about this reader were wrong in the same way: they were derived
// from a table read at the wrong base, or from an address scan run without
// PROCESS_VM_READ, and each time the resulting "nothing there" looked exactly
// like "the shim has no reader".
//
// What is measured, in a harness that has completed bring-up:
//
//   - The reader object's vtable is shim+0x4E40F0. Its slot 0 is shim+0x123610,
//     the function that builds a 0x38-byte task whose execute pointer is
//     shim+0x124190 and posts it. shim+0x4E4098 is a different table (slot 11
//     happens to hold the same 0x123610), and reading the two as one table is
//     what produced the earlier "slot 11" description.
//   - Bring-up constructs three of these objects within the first second, each
//     with its own pipe handle in +0xA8 (0x3C0 / 0x2F0 / 0x3C8 in one run), and
//     a non-null repost pointer in +0x38.
//   - shim+0x124190 is not a loop. It reads once with ReadFile on [object+0xA8],
//     sets the "a read landed" byte at +0xD8, then calls shim+0x114720(task, 0),
//     which only re-posts when [object+0x38] is non-null.
//   - The frames the harness sends are not written by the launch command object
//     at all: they are drained by shim+0x124410, which walks the reader's queue,
//     renders each entry through a virtual call on [entry+0x58], and writes the
//     result with WriteFile to the same [object+0xA8] handle. The reader whose
//     +0xA8 is 0x2F0 is the one whose queue count at +0x118 fell from 3 to 0
//     across the launch, and 0x2F0 is the handle the IAT trace reports the
//     112-byte frame going out on.
//
// So the transport is not missing on the embedder side, and the reason the
// browser never advances is not that nobody reads. It is that what leaves on
// that handle is what the reader rendered, and the browser's parser rejects it:
// a parent frame this process did not mint aborts the generation that receives
// it. See ParentMintNote for the only remaining route.
const ReaderNote = `The embedder-side reader is real and was measured: vtable shim+0x4E40F0 (slot 0 = shim+0x123610, the task poster), three objects built during bring-up with a pipe handle each in +0xA8 and a non-null repost pointer in +0x38; shim+0x4E4098 is a different table that happens to hold the same poster in slot 11, and reading the two as one table is what produced the earlier description of the reader as slot 11 of 0x4E4098; shim+0x124190 is not a loop - it reads once with ReadFile on [object+0xA8] and sets +0xD8 before calling shim+0x114720, which re-posts only when +0x38 is non-null, so one entry per generation is the expected count rather than evidence that the reader stopped; shim+0x124410 drains the reader's queue and writes each rendered entry with WriteFile to the same +0xA8 handle. The reader whose +0xA8 was 0x2F0 is the one whose +0x118 fell from 3 to 0 across the launch, and 0x2F0 is the handle the frame went out on, so reading and writing both happen - and a parent frame this process did not mint aborts the generation that receives it, which is why the browser still refuses the bytes.`

// Reader object vtable offsets, as they appear in a live host.
const (
	// ReaderVTableOffset is the object's own table. Its slot 0 is the poster.
	ReaderVTableOffset = 0x4E40F0
	// ReaderRemoteVTableOffset is the table stored at object+0x68.
	ReaderRemoteVTableOffset = 0x4E4790
	// ReaderPolicyVTableOffset is the table stored at object+0x70.
	ReaderPolicyVTableOffset = 0x4E4CE8
	// ReaderPostOffset builds and posts the read task. It is slot 0 of
	// ReaderVTableOffset and nothing else in the image takes its address, which
	// is why a static caller search reports zero.
	ReaderPostOffset = 0x123610
	// ReaderTaskOffset is the execute body of that task: one read, one flag, one
	// re-post attempt. It is not a loop, so a single entry per generation is the
	// expected count, not evidence that the reader stopped.
	ReaderTaskOffset = 0x124190
	// ReaderRepostOffset re-posts the task and returns immediately when the
	// object's +0x38 is null.
	ReaderRepostOffset = 0x114720
	// ReaderDeliverOffset drains the reader's queue and writes each rendered
	// entry out through the object's pipe handle.
	ReaderDeliverOffset = 0x124410
	// ReaderTaskPostTargetOffset is where ReaderRepostOffset jumps when +0x38 is
	// set; it reaches the indirect dispatch slot rather than any named function.
	ReaderTaskPostTargetOffset = 0x121FB0
)

// Reader object field offsets, all verified against live objects.
const (
	ReaderRefCountOffset  = 0x008
	ReaderRepostSlotOff   = 0x038
	ReaderRemoteOffset    = 0x068
	ReaderPolicyOffset    = 0x070
	ReaderSelfOffset      = 0x0A0
	ReaderPipeOffset      = 0x0A8
	ReaderOwnerOffset     = 0x0B0
	ReaderFlagsOffset     = 0x0B8
	ReaderReadLandedOff   = 0x0D8
	ReaderCapacityOffset  = 0x110
	ReaderQueuedOffset    = 0x118
	ReaderQueueHeadOff    = 0x120
	ReaderDeliveredFlagIn = 0x12A
)

// ReaderSample is one live reader object as it was observed.
type ReaderSample struct {
	Object   uint64
	Pipe     uint16
	Repost   uint64
	Queued   uint64
	Head     uint64
	Capacity uint64
}

// ReaderSampleNote explains the one sample that ties the reader to the frame
// that went out on the wire.
const ReaderSampleNote = `In one host, three readers were present at t=7s with pipe handles 0x3C0, 0x2F0 and 0x3C8 and queue depths 1, 3 and 2. Between t=7s and t=11s only the reader owning 0x2F0 changed, from 3 to 0, and 0x2F0 is the handle the 112-byte frame was written on. Nothing about that reader was broken: it drained its queue on demand, which is exactly the behaviour a reader that is never handed a minted frame shows.`

// ReaderSamples is the observed set, kept so a test can pin the shape.
var ReaderSamples = []ReaderSample{
	{Object: 0x13F0000B0500, Pipe: 0x3C8, Repost: 0x13F00015C430, Queued: 2, Head: 2, Capacity: 4},
	{Object: 0x13F0000B0F00, Pipe: 0x2F0, Repost: 0x13F00015C2D0, Queued: 3, Head: 3, Capacity: 4},
	{Object: 0x13F0000B1180, Pipe: 0x3C0, Repost: 0x13F00015C380, Queued: 1, Head: 1, Capacity: 4},
}

// ReaderForPipe returns the sample that owns a pipe handle, so a caller holding
// only the handle the frame went out on can name the reader behind it.
func ReaderForPipe(h uint16) (ReaderSample, bool) {
	for _, s := range ReaderSamples {
		if s.Pipe == h {
			return s, true
		}
	}
	return ReaderSample{}, false
}

// ReaderFamilyNote records a later measurement that corrects which function is
// the reader that runs.
//
// Counting the task body above looked like the natural way to answer "does the
// reader keep reading", and it answers zero. In a harness that completes
// bring-up and then sends the launch command, three counters read zero for the
// whole run - shim+0x124190 itself and both of its shim+0x114720 call sites,
// 0x124344 after a completed read and 0x12424A on the not-ready branch - while
// the same pipe handle takes reads and shim+0x124410 delivers twice.
//
// Recording the return address at each entry names the callers, and that closes
// the question: shim+0x123EB0 is entered from shim+0x1C4A13, inside
// 0x1C48F0..0x1C4B1A, a function whose body is three consecutive indirect calls
// through the mojo dispatch slot; and shim+0x124410 is entered only from
// shim+0x1239F0, the call at 0x1239EB, which belongs to 0x1237D0 - slot 2 of
// this reader's own vtable. Neither the read path's deliver call at 0x1240D9 nor
// the task body's at 0x1242A0 is ever taken.
//
// So the object built by shim+0x123610 is not the path that services the channel
// the browser talks on, and the deliver that does run is the vtable operation,
// not a read result being handed on. Attaching a counter to the reader that the
// structures describe rather than to the one that is running produces the same
// confident zero as reading a vtable at the wrong base.
const ReaderFamilyNote = `Counting the task body answers zero while the channel is being read: in a host that completed bring-up and then sent the launch command, shim+0x124190 and both of its shim+0x114720 call sites at 0x124344 and 0x12424A read zero for the whole run, while the same pipe handle takes reads and shim+0x124410 delivers twice. Recording the return address at the entry names the callers: shim+0x123EB0 is entered from shim+0x1C4A13 inside 0x1C48F0..0x1C4B1A, whose body is three consecutive indirect calls through the mojo dispatch slot, and shim+0x124410 is entered only from shim+0x1239F0, the call at 0x1239EB in 0x1237D0, which is slot 2 of this reader's own vtable - the read path's deliver at 0x1240D9 and the task body's at 0x1242A0 are never taken. The object built by shim+0x123610 therefore is not the path servicing the browser's channel, and the deliver that does run is the vtable operation rather than a read result being handed on. Putting a counter on the reader that the structures describe instead of the one that is running yields the same confident zero as reading a vtable at the wrong base. Recording the entry's arguments closes the last hole: the family entry is entered with rcx pointing at a reader object, rdx at a buffer descriptor and r8d at 0x70; the only delivery in the process comes from the vtable path with r8d = 4. That difference matters because the entry's r8d is not the read length - ReadFile takes its byte count from the fetched task at 0x12406C, not from the argument - so r8d is an identity the entry carries into the per-item comparison at 0x123FD4 (a qword compare of the item's +8 field against it), and every mismatch jumps to 0x1240E6, sets [rdi+0xB9] = 1 and returns through the release path. The zero therefore does not mean the queue was empty: it means every item that was read failed that comparison. Whether 0x70 is a length-like identity or something else is not established by this sample and is deliberately not named here.`

// The family that actually services the channel.
const (
	// ReaderFamilyEntryOffset is the entry the read path belongs to. Its ReadFile
	// site is at ReaderFamilyReadOffset and its deliver call site follows it.
	ReaderFamilyEntryOffset = 0x123EB0
	// ReaderFamilyReadOffset issues ReadFile on the object's pipe handle. The
	// bytes there are ff15b27946, an indirect call through the ReadFile slot
	// rather than a direct call, which is why a search for direct call sites
	// finds nothing.
	ReaderFamilyReadOffset = 0x124080
	// ReaderFamilyDeliverSiteOffset is the call to ReaderDeliverOffset that sits
	// in this family, immediately after the read. Measured: never taken.
	ReaderFamilyDeliverSiteOffset = 0x1240D9
	// ReaderDeliverSlotSiteOffset is where ReaderDeliverOffset is actually called
	// from, 0x1239EB inside 0x1237D0 - slot 2 of this reader's vtable.
	ReaderDeliverSlotSiteOffset = 0x1239EB
	// ReaderFamilyCallerOffset is the function that enters ReaderFamilyEntryOffset,
	// measured from the return address at the entry. Its body is three
	// consecutive indirect calls through the mojo dispatch slot.
	ReaderFamilyCallerOffset = 0x1C48F0
	// ReaderFamilyCallSiteOffset is the return address inside that caller.
	ReaderFamilyCallSiteOffset = 0x1C4A13
	// ReaderFamilyIdentityTestOffset is the comparison that decides whether a
	// read item is delivered: `cmp qword [r14+8], r12` where r12 holds the
	// identity the entry was called with. Every mismatch jumps to
	// 0x1240E6, which sets [rdi+0xB9] = 1 and returns through the release
	// path, so a rejected item and an empty queue are externally identical.
	ReaderFamilyIdentityTestOffset = 0x123FD4
	// ReaderFamilyRejectOffset is where that mismatch lands.
	ReaderFamilyRejectOffset = 0x123FD8
	// ReaderFamilyServedLength is the r8d the family entry is actually entered
	// with. It is not the read length - ReadFile takes its byte count from the
	// fetched task - it is the identity carried into the comparison at
	// ReaderFamilyIdentityTestOffset.
	ReaderFamilyServedLength = 0x70
	// ReaderSlotDeliverLength is the r8d the vtable deliver runs with. It is a
	// different value from the read path's because it is a different operation,
	// and comparing the two is what shows the two deliveries are not the same
	// step of the protocol.
	ReaderSlotDeliverLength = 0x4
	// ReaderFamilyRingOffset holds the ring of queued items, indexed by
	// ReaderFamilyCursorOffset. These five field offsets are object-relative,
	// not rdi-relative: the family entry is handed a pointer to the policy
	// subobject at +0x70 (`lea rsi, [rcx-0x70]` at 0x123ED0 recovers the base),
	// so every [rdi+N] it reads is really [base+0x70+N]. Recorded as rdi
	// offsets they read 0x098/0x0A0/0x0A8/0x0B0/0x0B9, which is why counting
	// them off the object looked like a plausible ring that never advanced.
	ReaderFamilyRingOffset = 0x108
	// ReaderFamilyCapOffset bounds that ring. The measured value is 4.
	ReaderFamilyCapOffset = 0x110
	// ReaderFamilyCursorOffset is the ring cursor this class advances with
	// wraparound once the item under it has been taken. It is the same field the
	// 0x4E40F0 reader reports as ReaderQueuedOffset, seen through the policy
	// pointer; +0xA8 on the object is ReaderPipeOffset instead, which is exactly
	// why a field read off the wrong class still looks like a plausible number.
	ReaderFamilyCursorOffset = 0x118
	// ReaderFamilyEndOffset is what the cursor is compared against, both before
	// the item is taken and after it is advanced. It coincides with
	// ReaderQueueHeadOff.
	ReaderFamilyEndOffset = 0x120
	// ReaderFamilyRejectFlagOffset is set to 1 by the rejection path so the
	// caller learns the entry gave up. It coincides with ReaderDeliveredFlagIn.
	ReaderFamilyRejectFlagOffset = 0x129
	// ReaderFamilyAdvanceOffset is where the cursor is incremented with
	// wraparound at the capacity.
	ReaderFamilyAdvanceOffset = 0x123FAE
	// ReaderFamilyBranchOffset is the second comparison, taken after the
	// identity test passes: it decides between delivering the next queued item
	// and leaving through the release tail.
	ReaderFamilyBranchOffset = 0x123FEC
	// ReaderFamilyDeliverTailOffset is where the next queued item is delivered.
	ReaderFamilyDeliverTailOffset = 0x1240B9
)

// ReaderFamilyRingNote records the measurement that closed the last ambiguity
// in this family.
//
// Counting the deliver call site read zero for a whole run and two explanations
// survived: the queue was empty, or every item failed the identity test. Both
// were wrong. Instrumenting the call immediately before the comparison (the
// site at 0x123FCF, because a four-byte cmp cannot hold a five-byte jump
// without being split) and recording the four numbers the branch actually reads
// gives, on a host that completed bring-up and then sent the launch command:
//
//	item8=0x70  want=0x70  queued=1  cap=0x4  end=0x1  flag9=0x0
//
// The item's +8 equals the identity the entry was called with, so the test at
// 0x123FD4 passes; the queue is not empty, since the cursor was 1 and the ring
// holds 4; the reject flag is clear. What stops the deliver is the second
// comparison: the cursor has already been advanced with wraparound at
// 0x123FAE, and 0x123FEC compares the new cursor (1) against the end marker
// (1). Equal, so the branch to the deliver tail is not taken and the entry
// leaves through the release path, freeing the item it took through its own
// vtable slot 0 with edx=1.
//
// So the read path does take the frame, does recognise it as its own, and then
// frees it instead of handing it on. What was written here first - that the
// deliver tail runs only when a further item is still queued, so one frame can
// never be delivered - is refuted by the two-frame run below.
const ReaderFamilyRingNote = `Instrumenting the call at shim+0x123FCF, immediately before the identity comparison, and recording the four numbers the branch reads gives item8=0x70, want=0x70, queued=1, cap=0x4, end=0x1 and flag9=0x0 in a host that completed bring-up and then sent launch. The item's +8 field equals the identity the entry was called with, so the comparison at 0x123FD4 passes; the ring is not empty, since the cursor is 1 and the capacity is 4; the rejection flag at 0xB9 is clear. What stops the deliver is the second comparison, and its exact bytes settle what it means: 0x123FDE loads the cursor from +0xA8, 0x123FE5 compares it with +0xB0, and 0x123FEC is jne 0x1240B9 - jump to the deliver tail when the two differ. Equality falls through to 0x123FF2, which frees the item it took through that item's own vtable slot 0 with edx=1 and returns through 0x12400B. The read path therefore does take the frame, does recognise it as its own, and then frees it instead of handing it on.
//
// The first explanation written here - consume one, hand on the next, so a single frame can never be delivered - was tested and is wrong. Sending two frames five milliseconds apart (LAUNCH_REPEAT=2, LAUNCH_GAP_MS=5) puts two items in the ring and reports queued=2, cap=0x4, end=0x2, flag9=0x0 with identity-test hits=3, and the deliver call site from the read path still reads zero. Two items change nothing, so the branch is not waiting for a successor; at the moment it is tested the advanced cursor equals the end marker in every sample taken, which is what makes the equality fall-through the normal outcome rather than an edge case. Why the cursor and the end marker track each other is the open question, and naming it is worth more than a fourth guess.
//
// One correction governs how all of the above should be read. The numbers were recorded rdi-relative because that is what the branch reads, but rdi is not the object: the entry is handed the policy subobject at +0x70, and its own first instruction recovers the base with a subtract of 0x70 at 0x123ED0. Every field above therefore sits 0x70 higher on the object - ring 0x108, capacity 0x110, cursor 0x118, end marker 0x120, reject flag 0x129 - which is exactly where the 0x4E40F0 reader reports capacity, queued count, queue head and delivered flag. The two classes were describing the same fields all along, from two different base pointers, and an external probe that looked for the cursor at the object's +0xA8 found the pipe handle instead and wrote a ring bound into it. Pushing the end marker was tried as well: three readers were located, each with one pipe, cursor and end marker equal and capacity 4, three writes landed and read back, and the host then died at 0xC000001D before launch. The equality is an invariant the shipped code relies on - the int3 and ud2 sites at 0x124175 through 0x124181 exist for the state where it does not hold - so this zero is not a gate that can be opened from outside.
//
// The first attempt at this instrumentation replaced a five-byte call with a jmp and kept the trampoline's own ret, so no return address was pushed and the host died at exit code 3221225501 before the report printed; the replacement has to be a call, matching the instruction it overwrites.`

// ReaderPeerNote records what adding the pipe handle to the record settled, and one
// probe that was removed instead of repaired.
const ReaderPeerNote = `Recording the field at +0xA8 relative to each site's own pointer separates two objects that the call counts had been treating as one. At the family entry that pointer is the policy subobject and the field reads 0x2; at the deliver site the pointer is the reader itself and the field reads 0x300 - a pipe handle in the host. Those are not two views of the same thing: read relative to the base, the family entry's cursor is at ReaderFamilyCursorOffset while +0xA8 on the object is ReaderPipeOffset, so the same number means different things in the two classes and reading it at the wrong site produces a plausible small number that looks like data. That collision has a cost beyond confusion: an external probe that looked for the cursor at the object's +0xA8 found the pipe handle and wrote a ring bound into it.

What the pipe makes concrete is that the delivery that does run is on the very handle the harness writes its launch frames to: in a two-frame run the IAT counter reports three 112-byte writes on handle 0x300, and the delivering reader reports pipe=0x300, so the deliver path is writing to the browser on the same channel, in the same 112-byte handshake envelope, with the same 0x0018 block-length word at offset 0x10. The host therefore is not silent towards the browser: it hands frames back three times over. What stays at zero is the read path's own deliver site at 0x1240D9, so the frame the harness sent is taken, recognised, and freed rather than answered, while three unrelated deliveries go out on the same pipe from the vtable route at 0x1239EB.

Attempting to instrument the deliver path's own WriteFile to see those three frames byte for byte cost two hosts: the site is a six-byte indirect call through the IAT slot, and both a five-byte replacement and a mis-computed branch skip inside the trampoline ended at exit 0xC000001D before the report printed. The probe was removed rather than repaired, because the fact it was meant to establish is already measured from the other side - the delivering reader's pipe equals the harness's write handle, and the IAT counter records the writes on that same handle.`
