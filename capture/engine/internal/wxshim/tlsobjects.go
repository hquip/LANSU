package wxshim

// A per-thread TLS block is not a scratch buffer: the shim walks a three-object graph out
// of it, and each object has a distinct owner. Fabricating the block means fabricating all
// three, in this order.
//
//	block+0x168  -> holder (8 bytes) -> [holder] -> context
//	block+0x170  -> per-thread registry
//	block+0x240  -> this thread's sequence, -1 when the shim has not assigned one
//	block+0x004  -> lazy-initialiser generation cookie, must start below the module
//	                generation so the shim runs its own std::map initialiser
//
// The context
//
//	ctx+0x00  vtable. A real client has shim+0x4E4C58, whose slot 0 is 0x386090.
//	ctx+0x08  refcount word.
//	ctx+0x10  the runner. 0x386090 reads it and addrefs it; a null runner makes the
//	          addref at 0x3CEE5D do `lock xadd dword ptr [rdi+8], eax` with rdi = 0,
//	          which is the fault that reports rcx = 8, rax = 1.
//	ctx+0x18  the ownership token: {+0x04 claimed sequence, +0x08 guard flag}.
//
// The ownership question is answered by 0x386740, which reaches the token through
// block+0x168 and asks 0x393F70 whether the caller's sequence equals the claimed one.
// A mismatch sends the tidy task to 0x1D3FA0, the fallback that posts through
// [ctx] -> vtable[0] -> the `jmp rax` thunk at [shim+0x58A5A8] (shim+0x4B2310 = FF E0).
// Without a runner in this process that slot can only drop the task, so a host that
// stands in for the client installs its own slot rather than the runner's.
//
// The registry is the object that is easy to miss. 0x1DC680 loads block+0x170, adds
// 0x20 and walks a {begin,end} container there looking for a pointer; its only caller,
// 0x379E10, is the registry's own destructor (it stores vtable shim+0x4E5480 first).
// So block+0x170 has to hold an object with that vtable and an empty container at +0x20.
// Parking anything else there -- zero, or the ownership token -- moves the walk to
// address 0x20 or to 0x2D8 and faults inside 0x1DC6BF.
const (
	// TlsHolderOffset is where the block points at its 8-byte holder.
	TlsHolderOffset = 0x168

	// TlsRegistryOffset is where the block points at its per-thread registry object.
	TlsRegistryOffset = 0x170

	// TlsGenerationOffset is the lazy-initialiser cookie at the head of the block.
	TlsGenerationOffset = 0x004

	// ContextSlotOffset is the vtable word inside a context.
	ContextSlotOffset = 0x000

	// ContextRefCountOffset is the refcount word inside a context.
	ContextRefCountOffset = 0x008

	// ContextRunnerOffset is the runner pointer inside a context; null faults in
	// ThreadPostAddRefOffset.
	ContextRunnerOffset = 0x010

	// ContextTokenOffset is the ownership token pointer inside a context.
	ContextTokenOffset = 0x018

	// TokenClaimedOffset is the claimed sequence inside a token.
	TokenClaimedOffset = 0x004

	// TokenGuardOffset is the guard flag inside a token; the predicate crashes on a
	// match only when this is set.
	TokenGuardOffset = 0x008

	// OwnershipPredicateOffset answers "does the calling thread own this token".
	OwnershipPredicateOffset = 0x386740

	// SequenceCompareOffset is the helper the predicate calls with the token.
	SequenceCompareOffset = 0x393F70

	// FallbackPostOffset is the path taken when the answer is "not mine".
	FallbackPostOffset = 0x1D3FA0

	// FallbackThunkSlot is the slot holding a `jmp rax` thunk that the fallback jumps
	// through, with rax loaded from the context's vtable slot 0.
	FallbackThunkSlot = 0x58A5A8

	// ThreadPostAddRefOffset is the addref that faults when the runner is null.
	ThreadPostAddRefOffset = 0x3CEE5D

	// RunnerPostOffset is the runner's own post entry, used as slot 0 in a real client.
	RunnerPostOffset = 0x386090

	// RunnerBindingVTableOffset is the context vtable in a real client.
	RunnerBindingVTableOffset = 0x4E4C58

	// RegistryVTableOffset is the registry vtable.
	RegistryVTableOffset = 0x4E5480

	// RegistryDestroyOffset is the registry destructor, and the only caller of the
	// container walk.
	RegistryDestroyOffset = 0x379E10

	// RegistryContainerOffset is the {begin,end} pair the walk reads inside a registry.
	RegistryContainerOffset = 0x020
)

// TlsObjectNote records the three-object graph and the two offsets that are easy to
// mistake for something else.
const TlsObjectNote = "TLS 块是三对象图：block+0x168 -> holder -> ctx（+0x10 runner、+0x18 token），" +
	"block+0x170 -> 每线程 registry（vtable shim+0x4E5480，+0x20 是 {begin,end} 容器，由析构器 0x379E10 " +
	"经 0x1DC680 遍历）。block+0x170 不能放 token：0x1DC680 会拿它 +0x20 当容器扫指针，放到 0x2D8 上崩。" +
	"ctx+0x10 为空时 0x386090 的 addref 在 0x3CEE5D 上 lock xadd [rdi+8] 崩（rcx=8）。"
