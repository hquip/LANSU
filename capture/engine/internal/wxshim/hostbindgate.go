package wxshim

// The bind half of bring-up is skipped on our host, and the guard that skips it
// is visible from a call-site counter. This file records which counter and what
// its zero means, because "the counter read zero" has been misread more than
// once in this project.
//
// InitCore (0x21E720) reaches the HostInterface bind in this order:
//
//	0x21F53C  call 0x208E30          CreateChannel: CreateNamedPipeW +
//	                                 CreateFileW + ConnectNamedPipe, i.e. the
//	                                 only place in the shim that can produce a
//	                                 cross-process platform channel
//	0x21F69F  call 0x17F7B0          wraps the invitation into a handle
//	0x21F6BC  mov rbx,[rdi+0xA8]     rdi is the runtime proxy
//	0x21F6C3  mov [rdi+0xA8],r15     the wrapped handle is parked on the proxy
//	0x21F6FE  call 0x3609D0          build an empty handle slot
//	0x21F714  call 0x360A80          pack the handle into that slot
//	0x21F721  mov [rsp+0x78],rax     THE GUARD'S INPUT
//	0x21F75A  call 0x2046E0          move it into the bind's out parameter
//	0x21F76C  cmp qword [rsp+0x78],0
//	0x21F772  je 0x21F800            <- everything below this line is skipped
//	0x21F778  lea r14,[rdi+0x50]     rdi+0x50 is the slot the bind fills
//	0x21F7F9  call 0x361600          bind HostInterface ("applet.mojom.HostInterface"
//	                                 at 0x4E8FE7) into rdi+0x50
//	0x3616C4    call 0x36C6B0        inside the bind: build the channel
//	0x36C71E      call 0x36C5B0      inside that: the channel factory, which
//	                                 stores a connector at [slot] and a 0x1F8
//	                                 remote at [slot+8]
//
// It is tempting to conclude from those zeros that the guard answered "nothing to
// bind" and the block never ran. That reading is wrong, and it was wrong for a
// tooling reason: the counters were installed AFTER InitCore. InitCore is the
// one call that reaches 0x21EF45 (the mint), 0x360A06/0x360AC1 (the pack),
// 0x21F76C (the guard) and 0x21F7F9 (the bind); installing the trampolines
// afterwards counts nothing on it and produces exactly the shape of "the whole
// block never ran" while `initcore rv=` still prints a value. Installed BEFORE
// InitCore, the same recipe faults with this stack:
//
//	shim+0x24d944 <- shim+0x222ac3 <- shim+0x360ac6 <- shim+0x21f868
//	             <- shim+0x14598f <- shim+0x3b047a <- shim+0x149781 ...
//
// 0x360AC6 is the return point of `call 0x20A8E0` inside 0x360A80, so the
// serialize really ran; 0x21F868 is inside the bind block 0x21F6C0..0x21FBA3 and
// is past the guard, so the guard really took the non-zero arm. What fails is
// the post the bind makes at 0x21F863 (`call 0x222A80`): its first two
// instructions are `mov rdi,[rcx+8]` and `lea rcx,[rdi+0x1d0]`, and the fault
// address is exactly 0x1D0, i.e. the runner slot was null. Measured on the same
// run: `proxy+0x1d0 source=... proxy+0x38=0x0 same=False` -- 0x21EE93 loads
// [proxy+0x1D0] but 0x21EF1E stores to [r15+0x38] after r15 was rebound to a
// fresh new(0x40) closure at 0x21EED7, so the runtime context never receives the
// runner and every later post through the proxy lands on address 0x1D0.
//
// So the thing to change is not the bind and not pair A: the host needs a
// runner reachable from the proxy slot the poster reads.
const HostBindGateNote = "The bind block is NOT skipped on our host. Its call-site " +
	"counters read zero only when the trampolines are installed after InitCore, " +
	"which is the one call that reaches 0x21EF45 (mint), 0x360A06 and 0x360AC1 " +
	"(pack), the 0x21F76C compare and its 0x21F772 je 0x21F800, and 0x21F7F9 " +
	"(bind). Installed before InitCore, the " +
	"same recipe faults at address 0x1D0 with the stack 0x24d944 <- 0x222ac3 <- " +
	"0x360ac6 <- 0x21f868: 0x360AC6 is the return of call 0x20A8E0 inside " +
	"0x360A80, so the handle was serialized, and 0x21F868 is inside 0x21F6C0.." +
	"0x21FBA3 past the guard, so the guard took the non-zero arm and pair B was " +
	"bound. That also settles the pack: 0x21F6FE calls 0x3609D0 (0x360A06) to " +
	"build the empty slot, 0x21F714 calls 0x360A80 (0x360AC1) to serialize the " +
	"handle it was handed, and 0x21F75A moves the result into the bind's out " +
	"argument through 0x2046E0. The failing step is the bind's completion post " +
	"at 0x21F863 (call " +
	"0x222A80), whose first instructions are mov rdi,[rcx+8] then lea " +
	"rcx,[rdi+0x1d0]: a null runner slot faults at exactly 0x1D0. Measured on " +
	"that run, proxy+0x38 was 0 while proxy+0x1D0 held the proxy itself, because " +
	"0x21EE93 loads [proxy+0x1D0] into r12 but 0x21EF1E stores it to [r15+0x38] " +
	"after r15 was rebound to a new(0x40) closure at 0x21EED7. That bind is the " +
	"only writer of host+0x50 and host+0x58: it calls 0x36C6B0 at 0x3616C4, which " +
	"calls the factory 0x36C5B0 at 0x36C71E to store a connector at the out slot " +
	"and a 0x1F8 remote beside it. The shipped client " +
	"leaves host+0x30 and host+0x38 at zero too, so neither of those is what the " +
	"poster reads: it is the runtime context's runner that has to exist. The fix " +
	"is therefore not the bind and not pair A -- both already work -- it is " +
	"whatever has to put a runner where the poster looks."

// Anchors for the bind gate, all shim RVAs.
const (
	// HostBindGateOffset is the compare that decides whether the bind runs.
	HostBindGateOffset = 0x21F76C
	// HostBindGateJumpOffset is the `je` that acts on the compare. It is not the
	// destination: it sits before the bind block.
	HostBindGateJumpOffset = 0x21F772
	// HostBindGateSkipTarget is where that `je` lands when the value is zero,
	// i.e. past everything that would build pair B.
	HostBindGateSkipTarget = 0x21F800
	// HostBindGateInputField is the stack slot the compare reads.
	HostBindGateInputField = 0x078
	// HostBindPackOffset packs the handle into the slot the guard reads.
	HostBindPackOffset = 0x21F714
	// HostBindPackHelper is that packer.
	HostBindPackHelper = 0x360A80
	// HostBindEmptySlotOffset builds the empty slot the packer fills.
	HostBindEmptySlotOffset = 0x21F6FE
	// HostBindEmptySlotHelper is that builder.
	HostBindEmptySlotHelper = 0x3609D0
	// HostBindMoveOffset moves the packed value into the bind's out parameter.
	HostBindMoveOffset = 0x21F75A
	// HostBindMoveHelper is the move helper.
	HostBindMoveHelper = 0x2046E0
	// HostBindOutField is the out parameter handed to the bind as r14.
	HostBindOutField = 0x050
	// HostBindCallOffset is the call into the bind itself.
	HostBindCallOffset = 0x21F7F9
	// HostBindTarget is the bind function.
	HostBindTarget = 0x361600
	// HostBindChannelOffset is the bind's own call into the channel build.
	HostBindChannelOffset = 0x3616C4
	// HostBindChannelHelper is that channel build.
	HostBindChannelHelper = 0x36C6B0
	// HostBindFactoryOffset is the factory call inside the channel build.
	HostBindFactoryOffset = 0x36C71E
	// HostBindFactory is the channel factory.
	HostBindFactory = 0x36C5B0
	// HostBindProxyHandleField is where the wrapped invitation is parked on the
	// proxy before the bind is attempted.
	HostBindProxyHandleField = 0x0A8
	// HostBindInterfaceNameOffset holds "applet.mojom.HostInterface".
	HostBindInterfaceNameOffset = 0x4E8FE7
)
