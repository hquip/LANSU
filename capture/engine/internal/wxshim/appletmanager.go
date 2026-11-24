package wxshim

// AppletManagerV3: the interface that actually starts an applet, and the field
// that decides whether it can.
//
// Everything in this investigation measured the browser side: it writes a 112-byte
// frame out on the platform channel, and the embedder is supposed to answer it. The
// reference implementation (WMPFWorkbench-go, hostcpp/main.cpp) never takes that
// route at all - it loads the shim in its own process, initialises browsing, asks
// the service for IAppletManagerV3, and calls LaunchApplet on the manager. That is
// the half the shipped client plays, and it is the half our host was missing.
//
// The interface is not exported by name, so it is reached the way the service's own
// dispatcher does it: GetBrowsingService -> vtable slot 0 (shim+0x1B8150) with the
// interface name, which strcmp's the name against a table of literals
// ("IAppletManagerV3" at shim+0x4FA77C) and returns the singleton from
// shim+0x2411E0 (shim+0x5CCF68).
//
// The manager's LaunchApplet is vtable slot 3 (shim+0x2434D0). Its measured
// signature is four arguments, not five:
//
//	LaunchApplet(this, app_id, cfg, cfg_len)
//
// The cfg is a (pointer, length) pair, not a C string and not an fbstring: the
// prologue keeps r8 as a source pointer, r9 as a length, and builds the fbstring
// itself with memcpy at 0x2436BC. The reference implementation's fifth argument,
// the event callback, has no counterpart here - in this build the callbacks are
// installed by other slots (shim+0x243F50 writes manager+0x50 and shim+0x244010
// writes manager+0x58), which is why the reference's mvt[6]/mvt[5] pair maps onto
// our slots 5 and 6 rather than onto the same numbers.
//
// The gate that makes it all moot or not is manager+0x10:
//
//	0x243999  mov r14, qword ptr [rcx + 0x10]      ; manager+0x10
//	0x24399d  test r14, r14
//	0x2439a0  je 0x243A5A                          ; no runner -> log and refuse
//	0x243C10  mov rcx, r14                         ; else post the task to it
//	0x243C16  call 0x1D3FA0
//
// With it null the function logs "LaunchApplet" + ", task_runner not init!" (the
// literals at shim+0x4EF1C3 and shim+0x502518) and dispatches a failure code of
// 100 through the mojo slot instead of launching anything. With it set the task
// it posts is a 0x78 closure whose execute function is shim+0x2415B0, and that
// body reads host = this->+0x18 and calls LaunchAppletStandalone (shim+0x35D9A0)
// on it. So slot 3 does not replace the standalone launcher - it wraps it in the
// manager's own bookkeeping, which is the part that was missing when calling the
// launcher directly produced a returned value and no renderer.
//
// manager+0x10 holds a 0x28-byte context shaped like the one TLS carries
// (vtable shim+0x4E4C58, +0x10 inner, +0x18 token, +0x20 flag), and shim+0x1D3FA0
// posts through its vtable slot 0. It is transplanted from the thread's TLS entry
// by shim+0x241391, which is why a host that fabricates TLS by hand never gets a
// manager that can launch.
//
// The A/B that names the gate is one field read in two processes. The live client
// (pid 15136) gives manager=shim+0x5CCF68, vtable shim+0x4E06F0, runner=0x4D180002C480
// with vtable shim+0x4E4C58, host=0x4D18000E0480, callback and event both set - gate
// OPEN. A shim we load ourselves gives the same manager at the same offset and the
// same vtable, but runner=0 callback=0 event=0 - gate CLOSED, so LaunchApplet in that
// process can only log and refuse. Loading the shim and resolving the interface are
// therefore not the missing parts; the missing part is the context the manager reads
// its task runner out of.
//
// The singleton is the object AT shim+0x5CCF68, not a slot holding a pointer to it:
// shim+0x2411E0 returns `lea rax,[0x5CCF68]` and the first field there is the
// manager's vtable. Reading the offset as a slot yields the vtable address, which is
// a plausible pointer that hides the mistake.
const AppletManagerNote = "AppletManagerV3 是真正起 applet 的接口。取法：GetBrowsingService -> vtable slot 0 " +
	"(shim+0x1B8150) 传接口名，它把名字与 shim+0x4FA77C 处的字面量表逐个 strcmp，命中后返回 " +
	"shim+0x2411E0 的单例（shim+0x5CCF68）。它的 LaunchApplet 是 vtable slot 3 (shim+0x2434D0)，" +
	"实测签名四参 (this, app_id, cfg, cfg_len)：cfg 是 (指针, 长度) 对，不是 C 串也不是 fbstring，" +
	"序言把 r8 当源指针、r9 当长度，自己在 0x2436BC 用 memcpy 组 fbstring。参考实现的第五参事件回调" +
	"在这个构建里没有对应物 —— 回调由另外两个槽安装（shim+0x243F50 写 manager+0x50、shim+0x244010 写 " +
	"manager+0x58），所以参考实现的 mvt[6]/mvt[5] 对应我们的 slot 5/slot 6 而不是同样的编号。" +
	"真正的闸门是 manager+0x10：0x243999 读它，为空则走 0x243A5A 打 \"LaunchApplet\" + " +
	"\", task_runner not init!\"（字面量在 shim+0x4EF1C3 与 shim+0x502518）并以 code 100 回一个失败，" +
	"非空则把 0x78 闭包（execute = shim+0x2415B0）投递到它上面；那个函数体读 host=this+0x18 再调 " +
	"LaunchAppletStandalone (shim+0x35D9A0)。所以 slot 3 不替代 standalone 启动器，它是把后者裹进 " +
	"manager 自己的记账里 —— 而直接调启动器会返回一个值却不产 renderer，缺的就是这层记账。" +
	"manager+0x10 是一个 0x28 字节的上下文，形状与 TLS 里那个一致（vtable shim+0x4E4C58、+0x10 inner、" +
	"+0x18 token、+0x20 标志），shim+0x1D3FA0 经它的 vtable slot 0 投递；它由 shim+0x241391 从线程 TLS " +
	"项搬进来，这就是手工伪造 TLS 的宿主永远拿不到一个能启动的 manager 的原因。"

const (
	// AppletManagerQueryOffset is browsing-service vtable slot 0, the dispatcher
	// that matches an interface name against shim+0x4FA700.. and returns the
	// singleton for a known one.
	AppletManagerQueryOffset = 0x1B8150
	// AppletManagerSingletonOffset is where the manager lives: shim+0x2411E0
	// returns it, and the singleton object itself starts at this image offset.
	AppletManagerSingletonOffset = 0x5CCF68
	// AppletManagerVTableOffset is the manager's vtable; slot 3 is LaunchApplet.
	AppletManagerVTableOffset = 0x4E06F0
	// AppletManagerLaunchSlot is the vtable index of LaunchApplet.
	AppletManagerLaunchSlot = 3
	// AppletManagerLaunchOffset is that slot's target.
	AppletManagerLaunchOffset = 0x2434D0
	// AppletManagerRunnerField is the gate: a 0x28-byte context, not a bare runner.
	// Null here means LaunchApplet logs "task_runner not init!" and refuses.
	AppletManagerRunnerField = 0x010
	// AppletManagerHostField is the applet host the posted task calls
	// LaunchAppletStandalone on.
	AppletManagerHostField = 0x018
	// AppletManagerCallbackField is where slot 5 stores its callback.
	AppletManagerCallbackField = 0x050
	// AppletManagerEventField is where slot 6 stores its callback.
	AppletManagerEventField = 0x058
	// AppletManagerTaskOffset is the execute function of the closure slot 3 posts.
	AppletManagerTaskOffset = 0x2415B0
	// AppletManagerRunnerNotInitLiteral and AppletManagerRunnerNotInitTail are the
	// two strings the refusal logs; together they read
	// "LaunchApplet, task_runner not init!".
	AppletManagerRunnerNotInitLiteral = 0x4EF1C3
	AppletManagerRunnerNotInitTail    = 0x502518
	// AppletManagerRefusalCode is the status the no-runner branch dispatches.
	AppletManagerRefusalCode = 100
	// AppletManagerInterfaceName is the literal the dispatcher compares against.
	AppletManagerInterfaceName = "IAppletManagerV3"
	// AppletManagerNameLiteralOffset is where that name lives in .rdata.
	AppletManagerNameLiteralOffset = 0x4FA77C
	// AppletManagerCfgInlineLimit is the length at or below which the cfg is copied
	// into the fbstring's inline buffer instead of being heap-allocated.
	AppletManagerCfgInlineLimit = 0x16
)
