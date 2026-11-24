package wxshim

// The applet host carries two connector/remote pairs, and the shipped client
// only ever fills the second one's remote with a dispatch object. This file
// records the measured shape so the difference between a working host and ours
// stays visible in code rather than in a session log.
//
// Measured on the shipped client (Weixin.exe, the only process that maps
// wmpf_host_export_x64.dll), reading only, with ReadProcessMemory:
//
//	manager = shim + 0x5CCF68          (the object itself, its first field is the vtable)
//	host    = [manager + 0x18]         (the applet host, vtable shim + 0x4E0D00)
//
//	host + 0x20 = connector A    vtable shim+0x4E0DE0   +0x28 points back at the runtime ctx
//	host + 0x28 = remote A       vtable shim+0x4E0EC0   +0x20 = 0
//	host + 0x50 = connector B    vtable shim+0x4E0DE0   (same class as A)
//	host + 0x58 = remote B       vtable shim+0x4E0EC0   +0x20 = live dispatch object
//
// Remote B's +0x20 is not another vtable object: it is a dispatch record whose
// +0x08/+0x10/+0x18/+0x20 hold four function pointers inside the shim
// (0x3618E0, 0x361950, 0x1A82B0, 0x36D330), whose +0x30 points back at
// connector B, whose +0x40 holds the vtable shim+0x4E0EE0 for an embedded
// sub-object, and whose +0x58 holds the ASCII bytes "wechat_". Remote A's +0x20
// is zero, so the two pairs are not interchangeable copies of one another.
//
// Our host builds pair A only. The applet-host constructor 0x35D320 does clear
// the pair-B slot for later use -- it runs `lea rcx,[rsi+0x50] / call 0x3613C0`,
// and 0x3613C0 is a 0x20-byte zeroing initialiser, not a builder -- and it does
// write the pair-B neighbour `[rsi+0x70] = shim+0x4E4FF0`, which our host shows
// correctly. What never happens on our host is the fill itself: after bring-up
// we read host+0x50 = 0 and host+0x58 = 0 on every run.
//
// That is the structural gap left after the launch path was made to complete:
// the launch command travels on pair A, whose remote is also the receiver the
// command object at host+0x48 points at, and pair A is complete and byte-for-byte
// the shipped shape on our host. Pair B, the one whose remote carries a dispatch
// object, is absent. Anything that reads pair B therefore finds nothing, and no
// amount of repairing the pair-A channel can substitute for it.
const HostPairNote = "The applet host has two connector/remote pairs. Pair A at " +
	"host+0x20/+0x28 is the launch path: the command object at host+0x48 points " +
	"its +0x08 at remote A, and this pair is complete and identical to the " +
	"shipped client on our host. Pair B at host+0x50/+0x58 uses the same two " +
	"vtables (connector shim+0x4E0DE0, remote shim+0x4E0EC0) but its remote's " +
	"+0x20 is a live dispatch record -- four function pointers at +0x08/+0x10/" +
	"+0x18/+0x20 (0x3618E0, 0x361950, 0x1A82B0, 0x36D330), a back-pointer to " +
	"connector B at +0x30, the embedded sub-object vtable shim+0x4E0EE0 at " +
	"+0x40, and the ASCII bytes \"wechat_\" at +0x58 -- whereas remote A's +0x20 " +
	"is zero, so the pairs are not interchangeable copies. The applet-host " +
	"constructor 0x35D320 only clears the pair-B slot (lea rcx,[rsi+0x50] / call " +
	"0x3613C0, a 0x20-byte zeroing initialiser, not a builder) and does write " +
	"its neighbour [rsi+0x70] = shim+0x4E4FF0, which our host shows correctly; " +
	"the fill itself never happens on our host, where host+0x50 and host+0x58 " +
	"both read zero on every run. Diagnosing that as a pair-A channel problem " +
	"is a misread: pair A is " +
	"complete, and what is missing is the second pair and whatever builds it."

// Offsets and anchors for the two connector/remote pairs.
const (
	// HostPairAConnectorField is the first connector's slot on the applet host.
	HostPairAConnectorField = 0x020
	// HostPairARemoteField is the first remote's slot on the applet host.
	HostPairARemoteField = 0x028
	// HostPairBConnectorField is the second connector's slot. Zero on our host.
	HostPairBConnectorField = 0x050
	// HostPairBRemoteField is the second remote's slot. Zero on our host.
	HostPairBRemoteField = 0x058
	// HostPairBNeighbourField is the field 0x35D320 does write, to the value
	// HostPairBNeighbourVTable; it is what proves the constructor ran.
	HostPairBNeighbourField = 0x070
	// HostPairBNeighbourVTable is written at HostPairBNeighbourField.
	HostPairBNeighbourVTable = 0x4E4FF0

	// HostConnectorVTable is shared by both connectors.
	HostConnectorVTable = 0x4E0DE0
	// HostRemoteVTable is shared by both remotes.
	HostRemoteVTable = 0x4E0EC0
	// HostPairBEmbeddedVTable sits at dispatch+0x40 inside remote B's dispatch.
	HostPairBEmbeddedVTable = 0x4E0EE0

	// HostPairBDispatchField is where remote B keeps its dispatch record.
	HostPairBDispatchField = 0x020
	// HostPairBDispatchFunc1..4 are the four pointers inside that record.
	HostPairBDispatchFunc1 = 0x3618E0
	HostPairBDispatchFunc2 = 0x361950
	HostPairBDispatchFunc3 = 0x1A82B0
	HostPairBDispatchFunc4 = 0x36D330
	// HostPairBDispatchBack = dispatch+0x30 points back at connector B.
	HostPairBDispatchBack = 0x030
	// HostPairBDispatchEmbedded = dispatch+0x40 holds HostPairBEmbeddedVTable.
	HostPairBDispatchEmbedded = 0x040
	// HostPairBDispatchTag = dispatch+0x58 holds the bytes "wechat_".
	HostPairBDispatchTag = 0x058

	// HostPairClearOffset is the 0x20-byte zeroing initialiser 0x35D320 calls on
	// the pair-B slot; it is not a builder.
	HostPairClearOffset = 0x3613C0
	// HostPairClearSize is how many bytes it clears.
	HostPairClearSize = 0x020
)
