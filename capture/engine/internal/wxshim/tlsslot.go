package wxshim

// The shim keeps per-thread state in two places that are easy to mistake for one,
// and bring-up only proceeds once both are satisfied on the thread that runs the task.
//
// Two readers, two storage locations
//
//	TlsGuardOffset (0x37AF40)    the thread-state guard
//	    mov ecx, [SequenceKeyOffset]     ; the TLS index, -1 until allocated
//	    cmp ecx, -1 / je <return 0>      ; refuses to look at any slot while unallocated
//	    call TlsGetValue                 ; Win32 reads TlsSlots[] at teb+0x1480 + key*8
//	    and eax, 3                       ; only the low two bits matter
//	    dec eax / cmp eax, 2 / setb al   ; state 1 or 2 answers true
//
//	SequenceReaderOffset (0x37AB50)   the sequence reader
//	    mov ecx, [TlsIndexOffset]        ; same number as the key, in practice
//	    mov rdx, gs:[0x58]               ; the shim's own pointer array
//	    mov rcx, [rdx + rcx*8]           ; dereferenced as a block
//	    mov ecx, [rcx + 0x240]           ; this thread's sequence, -1 when unassigned
//
// They print the same index and share nothing else. Writing through TlsSetValue moves
// only teb+0x1480 and leaves gs:[0x58][idx] untouched, which is how the split was
// measured; every earlier attempt to satisfy both with one write was therefore doomed,
// and the failure looked like an unsatisfiable guard rather than a misplaced value.
//
// Both readers can be served by one allocation, because the guard only inspects the low
// two bits of the value it is handed. A block whose address ends in ...2 answers "state
// 2", and the same address is still a readable block, so the sequence reader finds
// whatever was put at +0x240.
//
// The per-thread part matters as much as the split. The browsing-core task runs on a
// worker thread, and the fault reports showed it repeatedly landing there while the seed
// sat on the main thread (tid=9748 against seeded_tid=12572). Because TLS is per-thread,
// the seed has to be applied to every thread the process owns: write the block into
// teb+0x1480+key*8 directly for the Win32 side (there is no cross-thread TlsSetValue)
// and into that thread's gs:[0x58][idx] for the shim side.
//
// Allocation has to come first and can only happen once. The lazy allocator
// (SequenceKeyAllocOffset, 0x37B100) replaces -1 with a real index via lock cmpxchg and
// publishes buffer|3 through TlsSetValue; calling it a second time on a thread that
// already carries a state trips its test al,3 and int3s without any diagnostic.
const (
	// TlsGuardOffset is the thread-state guard: true when this thread's TLS value has
	// low bits 1 or 2.
	TlsGuardOffset = 0x37AF40

	// SequenceReaderOffset reads this thread's sequence out of the block the shim's own
	// TLS array points at, at +0x240.
	SequenceReaderOffset = 0x37AB50

	// SequenceKeyOffset holds the Win32 TLS index that TlsGuardOffset reads, or -1.
	SequenceKeyOffset = 0x5AB134

	// SequenceKeyAllocOffset lazily allocates that index and publishes buffer|3.
	SequenceKeyAllocOffset = 0x37B100

	// TlsIndexOffset holds the index used for the shim's own gs:[0x58] array.
	TlsIndexOffset = 0x5AD0A0

	// TlsSlotsOffset is where Win32 keeps TlsGetValue's value inside a TEB.
	TlsSlotsOffset = 0x1480

	// ThreadSequenceOffset is where the sequence reader finds the sequence inside the
	// block its TLS array entry points at.
	ThreadSequenceOffset = 0x240
)

// TlsSlotNote records the two-slot split and the per-thread requirement.
const TlsSlotNote = "TLS 双槽：0x37AF40 走 TlsGetValue（值在 teb+0x1480+key*8，只看低两位），" +
	"0x37AB50 走 gs:[0x58][idx]（当指针解引用，读 +0x240）；两者同号不同存储。" +
	"一个末两位为 2 的块同时满足两者。任务跑在工作线程上，所以种子必须按线程逐个写入。"
