package wxshim

// The product gate: why every step reports success and the applet path is skipped.
//
// Four tiny functions in the shim decide it, and all four were read out of the shipped
// binary (offsets are RVAs in wmpf_host_export_x64.dll):
//
//	shim+0x180950  Get()      mov eax,[rip+0x41cb32]   ; shim+0x59D488
//	                          ret
//	shim+0x180960  Set(r)     lea eax,[rcx-1000]
//	                          cmp eax,2001 (0x7D1)
//	                          mov eax,1000
//	                          cmovb eax,ecx            ; unsigned below -> keep the argument
//	                          mov [rip+0x41cb0f],eax   ; shim+0x59D488
//	                          ret
//	shim+0x180980             mov eax,[shim+0x59D488]
//	                          and eax,~2
//	                          cmp eax,1000
//	                          sete al                  ; the "v2 product" test
//	shim+0x1809A0  GetOk()    mov eax,[shim+0x59D488]
//	                          cmp eax,1003 (0x3EB)
//	                          setge cl
//	                          cmp eax,1022 (0x3FE)
//	                          setne al
//	                          and al,cl                ; >=1003 && !=1022
//
// The global's static initialiser is 1000, exactly one function writes it (shim+0x180960,
// which clamps into [1000, 3000]), and its only caller is shim+0x1B4710 -- the browsing
// service constructor, fed the configured "product-id".
//
// The task body tests it four instructions after InitCore returns:
//
//	0x1b86e7  call shim+0x21e720    InitCore: build the channel, spawn the browser
//	0x1b86ef  call shim+0x1b89c0
//	0x1b86f4  call shim+0x1809a0    GetOk
//	0x1b86f9  test al,al
//	0x1b86fb  je   0x1b870a         false -> skip 0x2495c0 / 0x2496b0
//
// So the gate is a plain threshold on the product id, and the two ids actually in play are
// both below it: the browser we launch gets --product-id=1002 from our own spawn line, and
// InitCore's own spawn line for the runtime writes 1000. 1002 < 1003 and 1000 < 1003, so
// GetOk is false in both processes and the applet half of the sequence is skipped -- with
// no error, no log line and no observable difference from "it worked". The reference
// implementation runs --product-id=3000 and also puts "product-id":3000 plus
// "enable-applet-v3":true in its cfg JSON for exactly this reason.
//
// Measured directly: writing 3000 into shim+0x59D488 and calling shim+0x1809A0 returns
// true ("gerr 1000 -> 3000 getok=True"), and with that write in place the pack and mint
// call sites inside the bind block (shim+0x360A06, shim+0x360AC1, shim+0x21EF45) fire for
// the first time in this harness -- they had read zero through every earlier round.
const ProductGateNote = "The product gate is a threshold, not a capability check. " +
	"shim+0x1809A0 is `g_err >= 1003 && g_err != 1022` against the global at " +
	"shim+0x59D488, whose static initialiser is 1000 and whose only writer is " +
	"shim+0x180960 -- a clamp into [1000, 3000] called once from the browsing service " +
	"constructor with the configured product-id. The task body tests it right after " +
	"InitCore (0x1b86e7 call 0x21e720, then 0x1b86f4 call 0x1809a0, then 0x1b86fb je) " +
	"and skips 0x2495c0/0x2496b0 when it is false. Both ids in play are below the " +
	"threshold: the browser gets --product-id=1002 from our spawn line, and InitCore's own " +
	"spawn line for the runtime writes 1000. So the applet half of the sequence is skipped " +
	"silently in both processes. Writing 3000 and calling the gate returns true, and with " +
	"that write the pack and mint sites inside the bind block fire for the first time."

const (
	// ProductGetOffset reads the global.
	ProductGetOffset = 0x180950
	// ProductSetOffset clamps its argument into [ProductFloor, ProductCeiling] and stores.
	ProductSetOffset = 0x180960
	// ProductV2TestOffset is `(g_err &^ 2) == 1000`.
	ProductV2TestOffset = 0x180980
	// ProductGateOffset is `g_err >= ProductOkFloor && g_err != ProductOkExcluded`.
	ProductGateOffset = 0x1809A0
	// ProductGlobalOffset is the .data dword all four read.
	ProductGlobalOffset = 0x59D488
	// ProductSetterOwner is the browsing service constructor that calls the clamp.
	ProductSetterOwner = 0x1B4710
	// ProductTaskBodyCall is where the task body calls the gate, after InitCore.
	ProductTaskBodyCall = 0x1B86F4
	// ProductTaskBodySkip is the `je` taken when the gate is false.
	ProductTaskBodySkip = 0x1B86FB
	// ProductTaskBodySkipTarget is where that branch lands.
	ProductTaskBodySkipTarget = 0x1B870A

	// ProductDefault is the global's static initialiser.
	ProductDefault = 1000
	// ProductFloor and ProductCeiling bound the clamp: (r - 1000) < 2001 unsigned.
	ProductFloor   = 1000
	ProductCeiling = 3000
	// ProductOkFloor is the gate's lower bound.
	ProductOkFloor = 1003
	// ProductOkExcluded is the one value above the floor that still fails.
	ProductOkExcluded = 1022

	// ProductShippedBrowser is what the shipped client passes to the browser.
	ProductShippedBrowser = 1002
	// ProductShippedRuntime is what InitCore's own spawn line writes.
	ProductShippedRuntime = 1000
	// ProductReferenceHost is what the reference implementation runs with.
	ProductReferenceHost = 3000
)

// ProductPasses reports whether id clears the gate.
func ProductPasses(id int) bool {
	return id >= ProductOkFloor && id != ProductOkExcluded
}
