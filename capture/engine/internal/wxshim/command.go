package wxshim

// The command channel: the parent-side object that asks the browser to do things.
//
// Measured chain (every offset is a shim or flue RVA; shim image_base 0x180000000):
//
//  1. In the shipped tree every child process is created while the applet-webview domain
//     (flue+0x2C4F130) is handling the inbound message 0x159A4300. Hooking flue+0x29D3700 and
//     reading the inbound message id at domain entry gives `from_id=0x159a4300` for LAUNCH #1..#3,
//     i.e. for network, gpu and the iLink utility alike.
//
//  2. flue+0x29D3700 is RenderProcessHostImpl::Init: its first instructions load
//     "..\..\content\browser\renderer_host\render_process_host_impl.cc" and the literal
//     " [ProcessTracing] RenderProcessHostImpl::Init called." at line 0x706. So a renderer is not
//     requested by a dedicated message; it materialises when JS is delivered to a webview.
//
//  3. The payload of 0x159A4300 is that JS. Decoding the folly::fbstring passed as the third
//     argument of its sender shows strings of the form
//     WeixinJSBridge._handleMessageFromWeixin({"__callback_id":"1000","__msg_type":"callback",...})
//     with the target webview id in the second argument (small integers 0x1b/0x1c).
//
//  4. The sender is shim+0x105F00. It is slot 29 of the class whose vtable is shim+0x4DEE00, and
//     slot 10 of that same vtable is shim+0x1035C0 -- the sender of 0x4AB78011, the only message our
//     host has ever produced and whose handler (flue+0x2C4C4F0) merely replies with a fixed code.
//
//  5. The object is built by bind (shim+0x35EA50) at 0x35EAE6 -- `call 0x102780(new(0x10),
//     [host+8])`, whose body is `[rax]=0x4DEE00; [rax+8]=rdx` -- and stored at holder+0x28, which is
//     host+0x48. Our host already runs that bind during bring-up, so host+0x48 carries vtable
//     shim+0x4DEE00 (measured: `host+0x48 obj=… +0x0=<shim base>+0x4dee00 +0x8=<host+0x28>`).
//
// The consequence is narrow and actionable: the command object is already alive in our host. What
// is missing is a call into it -- slot 29 with a webview id and a JS string -- not a construction,
// and not another inbound transport.
//
// That call was then made, and it does not yet reach the browser. Firing slot 29 from the host
// returns normally (the resolved slot equals shim base + 0x105F00 and the vtable check passes), yet
// watching the browser's inbound dispatch for the same window shows only 0x4AB78011 and never
// 0x159A4300. Slot 29 hands its message to [this+8], which is host+0x28 -- the remote bring-up's own
// 0x35D540 built -- so the message leaves the shim through a transport that never arrives, exactly
// the split that lets launch report result=1 with channel=0. Pointing that slot at the browser
// remote InitCore built (proxy+0x68, vtable shim+0x4E0EC0) does not change the outcome either: the
// swap takes effect, the call returns, and the browser still sees nothing. So the remaining work is
// on the transport, not on the command: host+0x28 has to become, or be replaced by, the remote that
// actually terminates in the browser.
const (
	// CommandVTableOffset is the vtable of the parent-side command object (host+0x48).
	CommandVTableOffset = 0x4DEE00
	// CommandConstructorOffset writes that vtable and the back-pointer; called by bind.
	CommandConstructorOffset = 0x102780
	// CommandBindStoreOffset is bind's store of the wrapper into holder+0x28 (== host+0x48).
	CommandBindStoreOffset = 0x35EAE6
	// CommandLaunchSenderOffset is vtable slot 10: sends 0x4AB78011 and only receives a fixed reply.
	CommandLaunchSenderOffset = 0x1035C0
	// CommandDeliverJSOffset is vtable slot 29: sends 0x159A4300, the JS delivery that spawns.
	CommandDeliverJSOffset = 0x105F00
	// CommandWebviewOpOffset is vtable slot 37: sends 0x10CC311D with a double argument.
	CommandWebviewOpOffset = 0x1068B0
	// CommandDeliverJSMessageID is the inbound id the browser spawns children for.
	CommandDeliverJSMessageID = 0x159A4300
	// CommandWebviewOpMessageID is the sibling id the same class sends.
	CommandWebviewOpMessageID = 0x10CC311D
	// CommandLaunchMessageID is the launch request our host sends.
	CommandLaunchMessageID = 0x4AB78011
	// CommandTargetSlotOffset is the receiver inside the command object: [host+0x48+8] == host+0x28.
	CommandTargetSlotOffset = 0x08
	// CommandBrowserRemoteOffset is proxy+0x68, the remote InitCore's own channel built.
	CommandBrowserRemoteOffset = 0x68

	// CommandCreateWebviewOffset is vtable slot 19: the webview creation command, sent once and
	// before any JS delivery (see CommandStreamNote).
	CommandCreateWebviewOffset = 0x105220
	// CommandCreateWebviewID is the id slot 19 assembles.
	CommandCreateWebviewID = 0x1D967E29
	// CommandCreateWebviewCallerOffset is the shipped caller that shows slot 19's real arity:
	// it sets edx/r8d/r9 and two stack slots, and the callee reads [rsp+0x150]/[rsp+0x158].
	CommandCreateWebviewCallerOffset = 0x368C28

	// CommandRemoteConnectOffset is the send path both slots end in (via remote vtable slot 2).
	CommandRemoteConnectOffset = 0x373A60
	// CommandRemoteChannelField caches the channel that path uses; non-zero means "already
	// connected" and the branch goes straight to the write instead of creating one.
	CommandRemoteChannelField = 0xC8
	// CommandRemoteChannelFactoryOffset creates that channel when the field is still zero.
	CommandRemoteChannelFactoryOffset = 0x36E520
	// CommandRemoteLinkedFlag makes 0x373A60 take the other branch entirely.
	CommandRemoteLinkedFlag = 0x178

	// CommandWriteSiteOffset is where 0x373A60 actually hands the frame on:
	// `mov rcx,[rdi+0xc8] / mov rdx,rsi / call 0x3715B0`.
	CommandWriteSiteOffset = 0x373B4D
	// CommandWriteCalleeOffset is that call's target; entering it proves the frame left the
	// command object rather than being dropped by one of the guards.
	CommandWriteCalleeOffset = 0x3715B0

	// CommandCreateWebviewCallerAOffset calls slot 19 at 0x368C28. It is reached from
	// CreateWebViewOnIOT (0x229770) through 0x22A312.
	CommandCreateWebviewCallerAOffset = 0x368B70
	// CommandCreateWebviewCallerBOffset calls slot 19 at 0x369D11. Its own caller is
	// AfterProcessLaunched (0x368E10) via 0x368F0D, whose literals are
	// "AfterProcessLaunched.LaunchApple" and "app_id = . succe".
	CommandCreateWebviewCallerBOffset = 0x369C70
	// CommandCreateWebviewAfterLaunchOffset is that after-launch continuation. It does not call
	// slot 19 itself; it hands off to 0x369C70.
	CommandCreateWebviewAfterLaunchOffset = 0x368E10
	// CommandCreateWebviewOnIOTOffset is the async continuation from webview_manager_proxy.cc
	// (literal "CreateWebViewOnIOT. this:.async_"). Neither it nor the two callers has a static
	// caller or a vtable slot, so synthesising the call has to reproduce the argument shape.
	CommandCreateWebviewOnIOTOffset = 0x229770
	// CommandCreateWebviewStackArgs is the argument count of 0x368E10. It reads three stack slots
	// past its own 0x1a8 frame and eight pushes ([rsp+0x218]/[rsp+0x220]/[rsp+0x228] in frame terms
	// equal entry [rsp+0x30]/[rsp+0x38]/[rsp+0x40]), i.e. arguments six, seven and eight.
	CommandCreateWebviewStackArgs = 8
	// CommandStackCookieTrap is where a wrong-shaped slot 19 call dies: the bounds check inside
	// 0xFD0D0 (`0xFD12C movzx eax,byte [rdi+0x18] / cmp eax,8 / jae 0xFD489`), not a logic branch
	// and not the callee's __security_check_cookie, which is what its address looks like from a
	// stack frame. Two different mistakes land here: too few arguments leave the stack slots as
	// caller garbage, and a seventh argument that is not a variant leaves tag byte +0x18 at 0x18
	// (a null pointer) or at whatever the allocator last held (measured 0xe8). Tag 0 takes the arm
	// at 0xFD171, which stores one zero byte and returns normally at 0xFD458.
	CommandStackCookieTrap = 0xFD489

	// CommandCreateWebviewArgCount is slot 19's real arity: three register arguments plus five on
	// the stack, read at entry [rsp+0x28] .. [rsp+0x40] once the 8 pushes and the 0xd8 frame are
	// accounted for.
	CommandCreateWebviewArgCount = 8
	// CommandCreateWebviewArg1StoreOffset is where the second argument (edx) is written into the
	// assembled message body at +8.
	CommandCreateWebviewArg1StoreOffset = 0x1052D1
	// CommandCreateWebviewArg2StoreOffset does the same for the third argument (r8d) at +0xc.
	CommandCreateWebviewArg2StoreOffset = 0x1052DB
	// CommandCreateWebviewArg4AppendOffset appends the fourth argument (r9, a folly::fbstring)
	// through 0xFDD40, the same appender the launch send uses.
	CommandCreateWebviewArg4AppendOffset = 0x1052F5
	// CommandCreateWebviewArg5Field is the stack offset of the fifth argument inside the frame: a
	// second folly::fbstring, appended through 0xFDD40 at 0x10535F.
	CommandCreateWebviewArg5Field = 0x140
	// CommandCreateWebviewArg6Field is the sixth argument: a pointer to four dwords copied into a
	// 0x18 sub-message at +8/+0xc/+0x10/+0x14.
	CommandCreateWebviewArg6Field = 0x148
	// CommandCreateWebviewArg6Dwords is how many dwords that pointer supplies.
	CommandCreateWebviewArg6Dwords = 4
	// CommandCreateWebviewArg7Field is the seventh argument, handed to 0xFD0D0 with r8b=1. It is
	// not a plain pointer: 0xFD0D0 reads a variant tag at +0x18 and an uninitialised buffer fails
	// the `cmp eax,8 / jae` bounds check. A zeroed 0x40 buffer with tag 0 is the shape that returns
	// through 0xFD171.
	CommandCreateWebviewArg7Field = 0x150
	// CommandCreateWebviewArg7VariantTag is the byte offset 0xFD0D0 inspects to select its arm.
	CommandCreateWebviewArg7VariantTag = 0x018
	// CommandCreateWebviewArg7TagZeroArm is the arm tag 0 jumps to; it stores one zero byte and
	// falls through to the normal return.
	CommandCreateWebviewArg7TagZeroArm = 0xFD171
	// CommandCreateWebviewArg7ConsumerOffset is the function the seventh argument is passed to.
	CommandCreateWebviewArg7ConsumerOffset = 0xFD0D0
	// CommandCreateWebviewArg7TagLimit is the bound the tag is checked against before the 8-way
	// jump table at 0x4E8FA0 is indexed.
	CommandCreateWebviewArg7TagLimit = 8
	// CommandCreateWebviewArg8Field is the eighth argument, an int stored at message +0x38.
	CommandCreateWebviewArg8Field = 0x158
	// CommandCreateWebviewArg8StoreOffset is where that int lands.
	CommandCreateWebviewArg8StoreOffset = 0x105450
	// CommandCreateWebviewReceiverField is [this+8]: the object slot 19 sends through, which for
	// the host's command object is the remote at host+0x28.
	CommandCreateWebviewReceiverField = 0x008
	// CommandCreateWebviewSendOffset is the send itself: `mov rcx,[rsi+8] / mov rdx,rdi /
	// call 0x202F70`, i.e. receiver first, assembled message second.
	CommandCreateWebviewSendOffset = 0x10545B
	// CommandCreateWebviewSendCalleeOffset is that call's target.
	CommandCreateWebviewSendCalleeOffset = 0x202F70
	// CommandCreateWebviewReleaseOffset frees the assembled message and the destination string
	// after the send (0x2048B0 then 0x1CD740).
	CommandCreateWebviewReleaseOffset = 0x105460

	// RenderProcessHostInitOffset is RenderProcessHostImpl::Init, the frame every spawn passes.
	RenderProcessHostInitOffset = 0x29D3700
	// RenderProcessHostInitFileOffset is its source file literal (line 0x706 in that file).
	RenderProcessHostInitLine = 0x706
	// WebviewDomainSpawnFrameOffset is the domain frame that leads towards Init on the first path.
	WebviewDomainSpawnFrameOffset = 0x2C4FBC5
	// InboundDispatchOwnerOffset is the dispatched function the webview domain is reached from.
	InboundDispatchOwnerOffset = 0x4B9CA90
)

// What the command channel finding means.
//
// Forty rounds tried to make the browser spawn a renderer by supplying inputs it might have been
// missing: an authenticated iLink session, a published ILinkService instance, a forced
// EnableILinkService flag, a correct mojo invitation, a live task receiver. Each of those was
// necessary in its own way and each turned out not to be the trigger, because the trigger is not a
// configuration at all.
//
// The shipped tree answers the question directly: hooking the child launcher and recording the
// inbound message id at domain entry shows every spawn happening under 0x159A4300, and the
// disassembly shows that launcher is RenderProcessHostImpl::Init while the message carries
// WeixinJSBridge._handleMessageFromWeixin JS addressed to a webview id. The parent does not request
// a renderer; it delivers JS to a webview, and delivery is what creates one.
//
// Both sends live on the same class, three slots apart in the same vtable: slot 10 is the launch
// request (0x4AB78011) whose handler only replies with a fixed code, slot 29 is the JS delivery
// (0x159A4300). Our host has only ever produced slot 10, which is why the browser stays at
// network+gpu no matter what state the iLink side is in.
//
// The object that carries those slots is host+0x48, and our own bring-up already builds it, so the
// remaining work is a deliberate call, not another transport: pass a webview id and a JS payload to
// slot 29 from the browser main thread and the renderer should appear.
const CommandChannelNote = "command channel (measured): in the shipped tree every child process is " +
	"created while the applet-webview domain (flue+0x2C4F130) handles the inbound message " +
	"0x159A4300; hooking the launcher gives from_id=0x159a4300 for all of them, and flue+0x29D3700 " +
	"is RenderProcessHostImpl::Init (its literals are render_process_host_impl.cc and " +
	"\"RenderProcessHostImpl::Init called.\" at line 0x706), so a renderer is not requested -- it " +
	"appears when JS is delivered to a webview. The payload of 0x159A4300 is exactly that JS " +
	"(WeixinJSBridge._handleMessageFromWeixin({...}) with a numeric webview id in the second " +
	"argument), and its sender is shim+0x105F00, slot 29 of the class whose vtable is shim+0x4DEE00 " +
	"-- the same vtable whose slot 10 is shim+0x1035C0, the sender of the launch request " +
	"0x4AB78011 whose handler only replies with a fixed code. That object is host+0x48: bind " +
	"(shim+0x35EA50) builds it at 0x35EAE6 by calling 0x102780 with [host+8], whose body sets " +
	"vtable 0x4DEE00, and stores it at holder+0x28. Our own host already runs that bind, and reading " +
	"host+0x48 shows vtable shim+0x4DEE00 with +0x8 pointing at host+0x28, so the object is alive " +
	"and what is missing is a call into slot 29 rather than any further transport or session state. " +
	"那条 0x159A4300 的收端路径（remote vtable slot 2 → 0x373A60）在两个分支上分叉：`cmp byte " +
	"[rdi+0x178],1` 走已连接分支，`cmp qword [rdi+0xc8],0` 非零则直接写、为零才用 0x36E520 新建通道；" +
	"我们宿主的 host+0x28 与 host+0x48+8 曾经漂移成两个不同分配，已实测同步后 same=True 且 slot 29 仍" +
	"正常返回、浏览器仍只见到 0x4AB78011——所以剩下的不是指针错位。官方出站流实测（cmdstream.py）" +
	"给出顺序：slot 19（0x1D967E29）先发一次，之后 slot 29 才发 121 次；slot 19 不是四参函数，" +
	"它读 [rsp+0x150]/[rsp+0x158]，四参调用会进入 0xFDD40 且永不返回。" +
	"命令通道已实测：官方树里每个子进程都在处理入站消息 0x159A4300 时创建，而该消息由 host+0x48 " +
	"那个对象的 slot 29（shim+0x105F00）发出，载荷是投递给某个 webview 的 WeixinJSBridge JS 串；" +
	"flue+0x29D3700 即 RenderProcessHostImpl::Init，说明渲染进程不是被申请出来的，而是投递 JS 时被创建。" +
	"本宿主的 host+0x48 已带同一张 vtable，且从主线程调用 slot 29 能正常返回，但同一窗口里浏览器侧入站派发" +
	"只见到 0x4AB78011、从未见到 0x159A4300——因为 slot 29 把消息交给 [this+8]=host+0x28，那是 bring-up 自建" +
	"的本地对端；把该槽换成 InitCore 那条浏览器 remote（proxy+0x68）也一样到不了。所以缺口已从「缺哪条命令」" +
	"移到「哪条传输真的落在浏览器上」。" +
	"决定性实测（remote-write 站点 shim+0x373B4D → 0x3715B0）：从主线程调用 slot 19 与 slot 29 时该点" +
	"命中 2 次，rcx 正是 launch channel（shim+0x4E0E70 那一族，0x35D540 用 CreateMessagePipe 造出来的" +
	"同进程一对），说明帧并没有被守卫丢弃，它被写进了一条两端都在本进程、对端从未交给浏览器的通道 —— " +
	"这就是为什么每次发送都报成功而浏览器入站直方图里只有 0x4AB78011。" +
	"只换 receiver（FIRE29_REMOTE）会让 launch 崩，因为 remote 的 +0x1d0 锁与序号属于 InitCore 线程；" +
	"只换 [receiver+0xc8] 指向 InitCore 的端点对象同样在写入中途崩，因为那个对象属于另一个类。" +
	"剩下要换的是该通道内部真正的管道句柄，而不是容器对象。" +
	"槽 19 的调用链已定位（决定性）：两处 `call 0x105220` 分别在 0x368C28（owner 0x368B70）与 " +
	"0x369D11（owner 0x369C70）；0x369C70 的 caller 是 0x368E10（字面量 " +
	"\"AfterProcessLaunched.LaunchApple\" 与 \"app_id = . succe\"），0x368B70 的 caller 是 " +
	"0x229770（字面量 \"CreateWebViewOnIOT. this:.async_\"，出自 webview_manager_proxy.cc）。" +
	"三者既无静态 caller 也无 vtable 槽，所以合成调用必须自己复现参数形状：0x368E10 在 8 次 push + " +
	"sub rsp,0x1a8 之后读 [rsp+0x218]/[rsp+0x220]/[rsp+0x228]（= 入口栈上的参数 6/7/8），再转手给 " +
	"slot 19 的 8 个参数。参数数不足时的死法不是逻辑分支失败，而是内层函数的 " +
	"__security_check_cookie 陷阱 shim+0xFD489（实测单独发槽 19 即死在这里）。" +
	"所以「先发槽 19 再发槽 29」这条手动路线需要完整的 8 个栈参数，不能靠试凑；" +
	"一旦参数补齐，剩下的仍是同一条本地通道问题。"
