package wxshim

// Pair B is not built during bring-up: an inbound message builds it. This file
// records the chain that was traced to prove that, because the difference
// decides what has to happen next.
//
//	0x35D320  applet host ctor   clears host+0x50 with 0x3613C0 (0x20 zeroing
//	                             initialiser, not a builder) and writes
//	                             host+0x70 = shim+0x4E4FF0 -- both happen on our
//	                             host, so the ctor did run
//	0x35D540  bring-up           fills pair A only (0x2098A0 -> 0x24C560 ->
//	                             0x35EA50); it never touches host+0x50
//	0x46CAD0  registration       takes lea r15,[0x4E4EC8] and hands it to
//	                             0x3E24B0, the mojo binder
//	0x4E4EC8  a dispatch table   slot 8 = 0x223310, slot 7 = 0x223300
//	0x223310  the filler         cmp qword [rcx+8],0 / je out -- it needs a bound
//	                             host -- then calls 0x100B50 and, on the way out,
//	                             calls 0x376860 with [rsi] to build the record
//	0x100B50  message router     switches on [[rdx+0x18]+0xC] with three ids that
//	                             read as 0x27670, 0x5D3E285 and 0x1AF0FC0C
//	0x376860  record builder     writes vtable shim+0x4E0EE0 at [rcx], then fills
//	                             the four function pointers and the back-pointer
//
// So remote B's +0x20 dispatch record exists in the shipped client because the
// browser has already sent pair B a message that the router recognised, and
// because host+0x48's receiver was bound so that 0x223310 got as far as its
// call. On our host neither condition has ever held: host+0x50 and host+0x58
// read zero on every run, and the filler has no static caller at all -- it is
// only reachable through slot 8 of the table that 0x46CAD0 registers.
//
// This is why repairing the pair-A channel could never have produced a
// renderer. Pair A carries the launch command outbound; pair B is the inbound
// side, and it is created on demand by the message that arrives there.
const HostPairFillNote = "Pair B is built by an inbound message, not by bring-up. " +
	"0x35D320 clears the slot with the 0x20-byte zeroing initialiser 0x3613C0 " +
	"and writes host+0x70 = shim+0x4E4FF0, and both of those do happen on our " +
	"host, so the constructor ran; 0x35D540 then fills pair A only. What fills " +
	"pair B is 0x223310, slot 8 of the dispatch table 0x4E4EC8 that 0x46CAD0 " +
	"registers through 0x3E24B0 (the mojo binder). 0x223310 first requires a " +
	"bound host -- cmp qword [rcx+8],0 / je -- then calls the router 0x100B50, " +
	"which switches on [[rdx+0x18]+0xC] over three ids (0x27670, 0x5D3E285, " +
	"0x1AF0FC0C), and on the way out calls 0x376860 to build the record that " +
	"ends up at remote B's +0x20: vtable shim+0x4E0EE0 at [rcx], four function " +
	"pointers (0x3618E0, 0x361950, 0x1A82B0, 0x36D330), the back-pointer to " +
	"connector B at +0x30, and the ASCII bytes \"wechat_\" at +0x58. 0x223310 " +
	"has no static caller, so it is reachable only through that slot. On our " +
	"host neither precondition has ever held: host+0x50 and host+0x58 read zero " +
	"on every run. Pair A carries the launch command outbound; pair B is the " +
	"inbound side and is created on demand, which is why repairing pair A could " +
	"never have produced a renderer."

// Anchors for the pair-B fill chain, all shim RVAs.
const (
	// HostPairFillOffset is the filler: slot 8 of HostPairFillTable.
	HostPairFillOffset = 0x223310
	// HostPairFillSiblingOffset is slot 7 of the same table.
	HostPairFillSiblingOffset = 0x223300
	// HostPairFillNeedsField is the field the filler checks before calling the
	// router; it must be non-zero for the fill to happen.
	HostPairFillNeedsField = 0x008

	// HostPairRouterOffset switches on the inbound message id.
	HostPairRouterOffset = 0x100B50
	// HostPairRouterIdField is read as [[rdx+0x18] + HostPairRouterIdOffset].
	HostPairRouterIdOffset = 0x00C

	// HostPairRecordOffset builds remote B's +0x20 dispatch record.
	HostPairRecordOffset = 0x376860
	// HostPairRecordStoreOffset is where the record builder is called from the
	// filler's tail.
	HostPairRecordStoreOffset = 0x101130

	// HostPairFillTable is the dispatch table holding the filler at slot 8.
	HostPairFillTable = 0x4E4EC8
	// HostPairFillSlot is the filler's index inside that table.
	HostPairFillSlot = 8
	// HostPairBindOffset is the mojo binder the table is registered through.
	HostPairBindOffset = 0x3E24B0
	// HostPairInstallOffset is the function that performs the registration.
	HostPairInstallOffset = 0x46CAD0
)

// HostPairRouterIDs are the three inbound message ids the router recognises.
// They are captured as read from the compare immediates; the third is the one
// whose branch decodes the payload.
var HostPairRouterIDs = []uint32{0x00027670, 0x05D3E285, 0x1AF0FC0C}
