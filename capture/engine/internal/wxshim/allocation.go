package wxshim

// Allocation ownership for anything the shim will free.
//
// The shim deletes every object it refcounts, and its delete goes through PartitionAlloc. The
// pointer-to-slot-span lookup at 0x3AFDD0 derives the owning pool root as
//
//	[[0x5CCD08 + pool*8] + (ptr & 0xFFFFFFFFFFE00000)]
//
// which only means anything for a pointer that came out of that allocator. In this process the
// pool table reads
//
//	pool[0] = 0                      <- thread-cache pool, never initialised here
//	pool[1] = 0x…c51000
//	pool[2] = 0x…c53000
//
// so any VirtualAlloc page handed to the shim for freeing lands on a null pool root and the crash
// surfaces at 0x3AFE22 (`mov rdi,[rcx+rax]`) or 0x3AFE33 (`mov rcx,[rdi+0x88]`) with rdi garbage.
//
// Observed twice, both times as our own bug rather than a property of the shim:
//   - the stand-in task runner allocated with VirtualAlloc and addref'd by 0x241391, which the
//     applet-manager singleton releases later;
//   - the runtime_path folly::fbstring: 0x1B8517 moves it into svc+0x48 and the unwinder frees it,
//     which faulted at 0x3AFE22 with rax=0x1E242600000 rcx=0x0 right after the task body unwound.
//
// Anything the shim may free therefore has to be allocated through the shim's own operator new
// (0x46F040: `mov ecx,size / call 0x46f040`, the same call the shim uses for its 0xB8 host, its
// 0x1E8 launcher context and its 0x40 task nodes). VirtualAlloc stays correct for scratch buffers
// the shim only reads — the shim never frees those.

// ShimOperatorNewOffset is the shim's operator new. Use it for any object or string payload that
// the shim itself will release.
const ShimOperatorNewOffset = 0x46F040

// PartitionAllocPoolTableOffset holds the pool-root table, 8 bytes per pool.
const PartitionAllocPoolTableOffset = 0x5CCD08

// PartitionAllocSlotSpanOffset is the pointer-to-slot-span lookup that fails when a foreign
// pointer is freed.
const PartitionAllocSlotSpanOffset = 0x3AFDD0

// PartitionAllocPoolZeroRoot reports that pool 0 is uninitialised in this process, which is why a
// VirtualAlloc pointer freed by the shim dies instead of being routed somewhere harmless.
const PartitionAllocPoolZeroRoot = true

// AllocationNote explains the ownership rule in the terms the harness had to learn it.
const AllocationNote = "shim 释放的对象必须来自 shim 自己的 operator new（shim+0x46F040）。" +
	"它的 delete 走 PartitionAlloc，0x3AFDD0 用 [[0x5CCD08+pool*8]+(ptr&0xFFFFFFFFFFE00000)] 求池根，" +
	"本进程 pool[0]=0，所以 VirtualAlloc 指针对应的池根是空，崩在 0x3AFE22/0x3AFE33。" +
	"实测两次：① 0x241391 addref 的替身 task runner（之后被 applet manager 释放）；" +
	"② runtime_path 的 folly::fbstring（0x1B8517 把它搬进 svc+0x48，任务体回退时释放，rax=0x1E242600000 rcx=0x0）。" +
	"shim 只读不释放的临时缓冲仍可用 VirtualAlloc。"
