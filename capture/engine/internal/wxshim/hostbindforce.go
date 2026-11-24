package wxshim

// The guard at 0x21F76C does take its skip arm on our host, and NOPing the je is
// what finally runs the applet-interface bind. HostBindGateNote says the opposite
// ("NOT skipped") and was written from counters that had been installed too late;
// this file records the measurement that corrects it.
//
// Counters installed before the task body (0x1B8370 is itself a caller of InitCore
// at 0x1b86e7, so the task body is what reaches the mint on a normal run) read:
//
//	mint            hits=1
//	mint-spawn      hits=1
//	mint-wrap       hits=1
//	pack-empty      hits=1
//	pack-serialize  hits=1
//	bind-hostiface  hits=0
//	bind-channel    hits=0
//	bind-factory    hits=0
//	post-runner     hits=1   rcx=&proxy+0x30
//
// and the task body then dies at 0x222AB5 with "access violation writing 0x1D0",
// which is the sequence guard storing its SRW lock through a null runner:
//
//	0x222AA3  mov rdi,[rcx+8]      rcx = &proxy+0x30 -> runner = [proxy+0x38]
//	0x222AB5  lea rcx,[rdi+0x1d0]  null -> the write faults at exactly 0x1D0
//
// So the pack ran and produced a null box, the guard saw null and jumped over the
// bind, and the poster was left without the runner it must notify. On the shipped
// client that field is not null: reading svc+0x38 (the real runtime proxy, vtable
// shim+0x4E5590 -- NOT svc+0x28, the runtime context with vtable shim+0x4E4C58,
// whose +0x38 is legitimately zero) gives
//
//	proxy+0x38 = 0x13d0000ad600   vtable shim+0x4E0EC0
//
// and shim+0x4E0EC0 is exactly the 0x1F8 remote that 0x361600 builds and stores
// with `0x3617d8 mov [rsi+8],r14`. In other words proxy+0x38 is the HostInterface
// remote the bind produces; it is empty here because the bind never ran.
//
// Turning `0x21F772 je 0x21F800` (6 bytes, `0f 84 88 00 00 00`) into six NOPs
// runs the bind unconditionally. Measured with that patch and nothing else changed:
//
//	bind-hostiface  hits=1  rcx=0x...c4630 rdx=0x...fdfa8
//	bind-channel    hits=1  rcx=0x...fdea0
//	bind-factory    hits=1  rcx=0x...fdea0 ret=0x...fdea0
//	post-runner     hits=0
//
// All three had been zero on every previous round, and the poster is no longer
// reached, so the task body now gets past it. The fault moves one layer down to
// 0x27C520 (`mov rax,[rcx]`, rcx null) reached from 0x204B63 inside the message
// assembler 0x2049B0, on the tidy path (stack: 0x414D85 <- 0x3CC0C3 <- 0x379B65
// <- 0x378C38 <- 0x37934E <- 0x1D3FE5 <- 0x378D50 <- 0x377CC3 <- 0x1ADD47).
// That is a later problem than the runner, not the same one.
//
// One hypothesis worth killing explicitly: the pack's serializer is not starved of
// mojo thunks. Both slots 0x20A810/0x20A8E0 forward through (0x5CCEA0 and
// 0x5CCEA8) sit inside the 0x178-byte block copied from the master template at
// 0x59B4D0, and on the running client they hold real image pointers
// (0x7ffc806a6750 / 0x7ffc806a67a0). The block copy covers them.
const HostBindForceNote = "The 0x21F76C guard does take its skip arm on our host: " +
	"counters installed before the task body read mint/mint-spawn/mint-wrap/" +
	"pack-empty/pack-serialize each 1 while bind-hostiface/bind-channel/" +
	"bind-factory stay 0, so the pack ran and returned a null box and 0x21F772 " +
	"je 0x21F800 jumped over 0x21F7F9. The poster is 0x21F863 (`call 0x222A80`), " +
	"and its first two instructions are 0x222AA3 `mov rdi,[rcx+8]` -- the runner " +
	"read through [proxy+0x30] -- then 0x222AB5 `lea rcx,[rdi+0x1d0]`, which is " +
	"why a null runner faults at exactly 0x1D0. NOPing that je runs the bind: all " +
	"three bind counters become 1 and post-runner drops to 0, because " +
	"proxy+0x38 -- the runner [proxy+0x30]+8 -- is now the HostInterface remote " +
	"0x361600 builds (`0x3617d8 mov [rsi+8],r14`, vtable shim+0x4E0EC0, the same " +
	"class the shipped client keeps there) instead of null. Read svc+0x38, whose " +
	"vtable is shim+0x4E5590, not svc+0x28: the latter is the runtime context with " +
	"vtable shim+0x4E4C58 whose " +
	"+0x38 is legitimately zero, and reading it is what made this field look " +
	"empty on the official tree too. The fault then moves to 0x27C520 " +
	"(`mov rax,[rcx]` with rcx null) reached from 0x204B63 in the message " +
	"assembler 0x2049B0 on the tidy path -- a later problem than the runner."

// Offsets pinned by HostBindForceNote.
const (
	// HostBindGuardJump is the `je 0x21F800` that skips the bind.
	HostBindGuardJump = 0x21F772
	// HostBindGuardJumpBytes is its shipped encoding; a patch must match it first.
	HostBindGuardJumpBytes = "0f8488000000"
	// HostBindGuardNOP is what an unconditional bind needs written there.
	HostBindGuardNOP = "909090909090"

	// ProxyRemoteVBase is the vtable of the object the shipped client keeps at
	// proxy+0x38 -- the same 0x1F8 remote class 0x361600 builds.
	ProxyRemoteVBase = 0x4E0EC0
	// ProxyRemoteStoreOffset is the bind's store `mov [rsi+8],r14` with
	// rsi = proxy+0x30, i.e. the instruction that fills proxy+0x38.
	ProxyRemoteStoreOffset = 0x3617D8
	// ProxyRunnerField is [proxy+0x38] as the poster reads it.
	ProxyRunnerField = 0x038
	// PosterLoadOffset is `mov rdi,[rcx+8]` in 0x222A80.
	PosterLoadOffset = 0x222AA3
	// PosterLockOffset is `lea rcx,[rdi+0x1d0]`, the address the null faults on.
	PosterLockOffset = 0x222AB5

	// RuntimeContextVBase is svc+0x28's vtable; its +0x38 is zero by design and
	// reading it is the mistake this file exists to prevent.
	RuntimeContextVBase = 0x4E4C58
	// RuntimeProxyVBase is svc+0x38's vtable, the object that actually owns the
	// runner field.
	RuntimeProxyVBase = 0x4E5590

	// PostBindFaultOffset is where the task body dies once the bind is forced.
	PostBindFaultOffset = 0x27C520
	// PostBindFaultCaller is the message-assembler call site that reaches it.
	PostBindFaultCaller = 0x204B63
)
