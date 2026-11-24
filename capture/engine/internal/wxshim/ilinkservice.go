package wxshim

// Offsets this file's note depends on. Kept here rather than inline in the string so the tests can
// pin them: an earlier round conflated the container slot with the flag slot, and swapping any of
// these would silently send the next reader to the wrong branch of EnsureILinkService.
const (
	// ILinkServiceContainerSlot is the global whose +0x28 slot holds the live ILinkService instance.
	ILinkServiceContainerSlot = 0xDC62DE8
	// ILinkServiceFlagSlot is a different global: it holds a POINTER to a flag object.
	ILinkServiceFlagSlot = 0xDC62690
	// ILinkServiceEnableField is EnableILinkService inside that flag object.
	ILinkServiceEnableField = 0x08
	// ILinkServiceShutdownField is IsShuttingDown inside that flag object.
	ILinkServiceShutdownField = 0x09
	// ILinkServiceInstanceField is where the container keeps the instance.
	ILinkServiceInstanceField = 0x28

	// EnsureILinkServiceOffset reads the flag and either creates an instance or restarts a dead one.
	EnsureILinkServiceOffset = 0x2646B80
	// ILinkServiceCreateOffset builds the instance (its only caller is 0x2646E24 in the flag-set path).
	ILinkServiceCreateOffset = 0x2656490
	// ILinkServiceBindOffset binds flue.mojom.ILinkServiceHost; success publishes the instance.
	ILinkServiceBindOffset = 0x423A7D0
	// ILinkServiceShutdownOffset clears the container.
	ILinkServiceShutdownOffset = 0x2647F40
	// ILinkServicePublishStoreOffset is the single store that publishes an instance.
	ILinkServicePublishStoreOffset = 0x2646EDB
	// ILinkServiceClearStoreOffset is the single store that clears one.
	ILinkServiceClearStoreOffset = 0x26480E8
	// ILinkServiceBindingNameOffset is the "flue.mojom.ILinkServiceHost" literal. It is not the
	// 0x4E8FE7 that applet.mojom.HostInterface sits at in the shim: flue is a separate image, and the
	// authority is the lea that loads it, 0x2646E96 + 7 + 0x999A018 = 0xBFE0EB5.
	ILinkServiceBindingNameOffset = 0xBFE0EB5

	// AppletWebviewDomainOffset is the applet-webview domain every child spawn sits under.
	AppletWebviewDomainOffset = 0x2C4F130
	// IlinkLaunchAppletOffset is ILinkService::LaunchApplet on the browser side.
	IlinkLaunchAppletOffset = 0x2C6A730
	// IlinkRequestSendOffset builds and sends the 0x1EB3076F request towards the iLink service.
	IlinkRequestSendOffset = 0x2C6F540

	// InboundDispatchOffset is the function whose forward at +0x168 is the only way the applet-webview
	// domain is reached. It runs in our own browser (7 times per life) while the shipped one idles at
	// zero, so inbound traffic exists and a dead channel is not the explanation.
	InboundDispatchOffset = 0x4B9CA90
	// InboundForwardOffset is the mojo forward inside it, and InboundReturnOffset the instruction after
	// it -- a return point, so probes attach to the function and count on leave.
	InboundForwardOffset = 0x4B9CBF8
	InboundReturnOffset  = 0x4B9CC02
	// TaskEnqueueOffset appends a task to a sequenced runner's ring.
	TaskEnqueueOffset = 0x3875C0
	// RunnerRing* are that ring's bookkeeping: begin, end, read position, count. Count going 0 -> 1 on
	// every enqueue and back to 0 before the next means the ring drains.
	RunnerRingBeginOffset = 0x038
	RunnerRingEndOffset   = 0x040
	RunnerRingReadOffset  = 0x050
	RunnerRingCountOffset = 0x058
)

// The iLink service instance, and why forcing one flag publishes it.
//
// flue+0xDC62DE8 is the iLink service container: a 0x30-byte object whose +0x28 slot holds the live
// ILinkService instance. flue+0xDC62690 is a different thing -- a slot holding a POINTER to a flag
// object, read as `mov rax,[rip+...]` at flue+0x2646CD2, whose +8 byte is EnableILinkService and +9
// byte is IsShuttingDown.
//
// EnsureILinkService (flue+0x2646B80) consults that flag after taking the container apart:
//
//	0x2646CD9  cmp byte [rax+8],0 / jne 0x2646CE9   ; flag set -> create instance
//	0x2646CDF  cmp byte [rax+9],1 / jne 0x2646F94  ; otherwise: "crashed, restarting service"
//
// The 0x2646F94 branch builds a 0x20-byte "ILink Service" name block and a 0x40-byte callback
// object, then re-checks container+0x28 at 0x2646EB: when it is empty it falls through to the bind
// path at 0x2646EF7. A static sweep over every RIP-relative reference to the container shows only two
// functions ever touch it -- EnsureILinkService, whose single publish store is 0x2646EDB, and
// ShutDownILinkService (flue+0x2647F40), which clears +0x28 at 0x26480E8. So with the flag clear
// there is no other path that could have produced an instance.
//
// Reading the flag on a running shipped browser shows 0 in both hosts, which reads like "the flag is
// not the lever". It is a measurement artifact: the shipped instance is published by an
// EnsureILinkService call that lands before an external attach can observe anything, so the value
// seen later says nothing about the value at that moment. Writing 1 and calling EnsureILinkService
// from the browser main thread does publish -- pre container=0x0, post container with a real +0x08
// and +0x28 instance, stable for the rest of the run.
//
// Publishing alone is not enough. With a live instance the browser still spawns only network and gpu,
// and the counters for the sends that would follow (the 0x1EB3076F request at flue+0x2C6F540,
// ILinkService::LaunchApplet at flue+0x2C6A730, the applet-webview domain at flue+0x2C4F130) all stay
// at zero. So the instance is not what turns into work; something else asks for the work and the
// instance only makes answering it possible.
//
// Watching a shipped browser from birth shows what that something is, and it is not iLink at all: the
// binder (flue+0x423A7D0) fires 194 times in one life and the applet-webview domain 122 times, both
// driven from the inbound dispatch at flue+0x4B9CC02, while 0x2656490 (the create-instance callee)
// never runs once. A forced instance therefore cannot stand in for it.
const ILinkserviceNote = "iLink service container and flag (measured): container at flue+0xDC62DE8 " +
	"holds the instance at +0x28; flag slot flue+0xDC62690 holds a POINTER to an object whose +8 is " +
	"EnableILinkService and +9 is IsShuttingDown. EnsureILinkService (flue+0x2646B80) bails to the " +
	"\"crashed, restarting service\" branch at 0x2646CDF unless the flag is set, and only two " +
	"functions ever touch the container (EnsureILinkService with its single publish store at " +
	"0x2646EDB, and ShutDownILinkService flue+0x2647F40 clearing +0x28 at 0x26480E8). Reading the " +
	"flag on a live shipped browser shows 0 in both hosts, which looks like the flag is not the " +
	"lever; that is a measurement artifact, because the shipped instance comes from a call that " +
	"lands before an attach can observe it. Forcing the flag to 1 and calling EnsureILinkService " +
	"from the browser main thread does publish (pre container=0x0, post a real +0x28), yet it " +
	"unlocks no children: only network and gpu appear, and flue+0x2C6F540 (id 0x1EB3076F), " +
	"flue+0x2C6A730 (ILinkService::LaunchApplet) and flue+0x2C4F130 (applet webview) stay at zero. " +
	"Watching the shipped browser from birth shows why: the binder flue+0x423A7D0 fires 194 times " +
	"and the webview domain 122 times in one life, both from the inbound dispatch at flue+0x4B9CC02, " +
	"while flue+0x2656490 never runs once -- so the instance is not what turns into work. " +
	"Two follow-up measurements narrow the gap further. Inbound dispatch (flue+0x4B9CA90, the " +
	"function whose forward at 0x4B9CBF8 is the only way the applet-webview domain is ever " +
	"reached) does run in our own browser -- 7 times over one life -- while the shipped browser " +
	"is at 0 for the same idle window, so the channel does carry traffic inward and the missing " +
	"webview call is not a dead pipe. And the launch task really is consumed: hooking " +
	"flue+0x3875C0 on the receiver shows +0x58 count go 0 -> 1 on every enqueue and back to 0 " +
	"before the next one, with +0x50 read position climbing 7,8,9,10,11, so the ring drains and " +
	"the task is not stranded in a queue. What remains is that none of those dispatches is the " +
	"one that asks for an applet webview. " +
	"展现实例不代表有人请求工作：本宿主造出实例后仍只有 network 与 gpu，binder 与 webview 域均为零；" +
	"但入站派发确有 7 次、环形队列的 count 0→1→0 且读位置递增，说明通道有流量、任务也被取走，缺的是那一条请求。"
