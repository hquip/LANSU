package wxshim

// The task runner object (vtable shim+0x4E0FE0, allocated 0x1F8 bytes by 0x25FC90 with the
// constructor at 0x3867D0) carries TWO independent queue groups, and conflating them is what
// makes a fabricated runner accept a task and then never run it.
//
// Group one is the bucket ring that 0x3875C0 (the enqueue reached through
// ctx -> 0x385B10 -> 0x385C10 -> 0x3875C0) writes into:
//
//	+0x30  bucket vector begin      0x38DA90 is handed `lea rcx,[rdi+0x30]` and treats
//	                                [rcx] as begin, [rcx+8] as read cursor, [rcx+0x10] as
//	                                write cursor, [rcx+0x18] as cap end, [rcx+0x20] as the
//	                                head offset in tickets.
//	+0x38  read cursor             `0x3876F2 mov r8,[rdi+0x38]`
//	+0x40  write cursor            `0x3876F6 mov rax,[rdi+0x40] / cmp r8,rax / je ud2`
//	+0x48  cap end
//	+0x50  head offset in tickets
//	+0x58  live count
//
// One bucket holds 0x18 slots of 0xA8 bytes (0xFC0 total) and the destination slot is
// `[r8 + (ticket/0x18)*8] + (ticket%0x18)*0xA8` (`0x38770B` mul by 0xAAAAAAAAAAAAAAAB, shr 4,
// then `0x387735 add rcx,[r8+rdx*8]`). A flat slot buffer at +0x38 therefore produces a slot
// address in unmapped memory and faults inside the 0x20-byte copy helper 0x1EC9E0 with a
// garbage destination.
//
// Group two is the ready vector every consumer reads, and it hangs off the sub-object at
// +0xB8 rather than off +0x30:
//
//	+0xA8  side queue A            0x388E90 does `mov rax,[rsi+0xa8] / cmp qword [rax+0x28],0`
//	+0xB0  side queue B            same shape, plus 0x389540 reads the byte at [[+0xb0]+0x40]
//	+0xB8  a container object      0x387C50 does `lea rcx,[rsi+0xb8]` and hands it to 0x390740
//	+0xC0  that container's begin  what 0x3890D0 (dequeue) compares against +0xC8
//	+0xC8  that container's end
//	+0xD0  its cap end
//
// Measured on Weixin.exe 16484 (the only client process that loads the shim), the bucket ring is
// empty (`+0x50 = 0x23` tickets already rolled, `+0x58 = 0`) while the ready vector holds exactly
// one 0xA8 slot (`+0xC0 = 0x...7C600`, `+0xC8 = 0x...7C6A8`, `+0xD0 = 0x...7C750`). So the two
// groups are different structures and a task handed to the ring does not become runnable until
// something promotes it.
//
// The promotion is gated on the global feature block at shim+0x5CC770, and both bytes the enqueue
// tests there are zero on the shipped client as well as on a fabricated host
// (`+0xEA = 0`, `+0xF9 = 0`; `0x3877EE mov rax,[0x4fae18] / movzx eax,[rax+0xea] / test al,al /
// je 0x3878AA` and `0x387D86` the same for +0xF9). That excludes both "the host is missing a
// feature flag" and "the drain is the missing step" -- on the shipped client the drain at 0x387D70
// also returns immediately.
//
// What remains, and what the counters say, is a wakeup: after a successful enqueue
// (`inner->enqueue` returns non-zero, `post->inner-run` returns non-zero) the closure body
// shim+0x2415B0 that would call LaunchAppletStandalone is never entered, because nothing polls the
// ready vector. 0x387C50 is the function that does exactly that -- `lea rcx,[rsi+0xb8]`,
// 0x390740 to move one slot out, 0x3890D0 for the notifier -- and it has no static caller and no
// vtable slot, so on a host that never installs the shipped message loop it is never reached.
const RunnerQueueNote = "The runner has two queue groups and the enqueue only fills the first. " +
	"0x3875C0 writes the bucket ring at +0x30/+0x38/+0x40/+0x48/+0x50/+0x58, where one bucket " +
	"is 0x18 slots of 0xA8 bytes and the address is [begin+(ticket/0x18)*8]+(ticket%0x18)*0xA8. " +
	"The ready vector the consumers read is different: +0xA8/+0xB0 are two side queue objects and " +
	"+0xB8 is a container whose +0x08/+0x10 are the begin/end that 0x3890D0 compares. On " +
	"Weixin.exe 16484 the ring is empty while +0xC0..+0xC8 differs by one 0xA8 slot, so a task in " +
	"the ring is not yet runnable. The promotion path 0x38E700 is gated on byte shim+0x5CC770+0xEA, " +
	"which is zero on both the shipped client and a fabricated host, and the drain 0x387D70 is " +
	"gated the same way on +0xF9, also zero on both -- so neither a missing feature flag nor the " +
	"drain explains the gap. The remaining step is the wakeup: 0x387C50 takes " +
	"`lea rcx,[rsi+0xb8]`, calls 0x390740 to move one slot out and 0x3890D0 to notify, and it has " +
	"no static caller and no vtable slot, so a host without the shipped message loop never runs it " +
	"and the closure body shim+0x2415B0 is never entered."

// Runner queue field offsets, all relative to the runner object.
const (
	// RunnerSideQueueAField and RunnerSideQueueBField hold small objects whose +0x28 is a
	// count; every consumer dereferences both without a null check.
	RunnerSideQueueAField = 0x0A8
	RunnerSideQueueBField = 0x0B0
	// RunnerReadyContainerField is the sub-object 0x387C50 passes to 0x390740.
	RunnerReadyContainerField = 0x0B8
	// RunnerReadyBeginField and RunnerReadyEndField are the range 0x3890D0 dequeues from;
	// equal pointers mean "nothing ready".
	RunnerReadyBeginField = 0x0C0
	RunnerReadyEndField   = 0x0C8
	RunnerReadyCapField   = 0x0D0
	// RunnerBucketBeginField, RunnerBucketReadField and RunnerBucketWriteField are the
	// bucket-pointer vector the enqueue at 0x3875C0 writes.
	RunnerBucketBeginField = 0x038
	RunnerBucketReadField  = 0x038
	RunnerBucketWriteField = 0x040
	// RunnerBucketCapField bounds that vector.
	RunnerBucketCapField = 0x048
	// RunnerHeadOffsetField and RunnerLiveCountField are the ticket offset and live count.
	RunnerHeadOffsetField = 0x050
	RunnerLiveCountField  = 0x058
)

// Sizes and targets used to validate the queue layout.
const (
	// RunnerBucketSlots is how many slots one bucket holds; the enqueue divides the ticket by
	// this (`mul 0xAAAAAAAAAAAAAAAB / shr rdx,4`).
	RunnerBucketSlots = 0x18
	// RunnerSlotSize is one slot, and also the stride 0x390740 steps by
	// (`imul r14,r8,0xa8`).
	RunnerSlotSize = 0xA8
	// RunnerBucketSize is one bucket in bytes.
	RunnerBucketSize = RunnerBucketSlots * RunnerSlotSize
	// RunnerEnqueueOffset is the only writer of the bucket ring.
	RunnerEnqueueOffset = 0x3875C0
	// RunnerDequeueOffset reads only the ready range at +0xC0/+0xC8.
	RunnerDequeueOffset = 0x3890D0
	// RunnerQueueEmptyOffset answers "nothing queued" from the ready range and both side queues.
	RunnerQueueEmptyOffset = 0x388E90
	// RunnerPumpOffset performs the wakeup: `lea rcx,[rsi+0xb8]`, 0x390740, 0x3890D0.
	RunnerPumpOffset = 0x387C50
	// RunnerReadyMoveOffset is what 0x387C50 calls to move one slot out of the ready range.
	RunnerReadyMoveOffset = 0x390740
	// RunnerDrainOffset is the wrap-time drain, gated on shim+0x5CC770+0xF9.
	RunnerDrainOffset = 0x387D70
	// RunnerPromoteOffset is the promote path, gated on shim+0x5CC770+0xEA.
	RunnerPromoteOffset = 0x38E700
	// RunnerFeatureBlockOffset is the global block both gates live in.
	RunnerFeatureBlockOffset = 0x5CC770
	// RunnerPromoteGateByte and RunnerDrainGateByte are the two bytes read out of it.
	RunnerPromoteGateByte = 0xEA
	RunnerDrainGateByte   = 0xF9
)
