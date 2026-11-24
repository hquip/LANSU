package wxshim

// A launch is sent into a channel, and the shim holds four different channel classes at once.
// Telling them apart is the whole problem: three of them accept the send and report success, and
// only the fourth ever reaches the browser.
//
// Measured in the self-hosted host (one run, all four objects alive at the same time):
//
//	object                    vtable         slot 0 / notable slots
//	launch channel            shim+0x4E0E70  0x371580 0x3715B0 0x3715D0 0x3715F0 0x371670 0x371690
//	launch endpoint           shim+0x4E0F10  0x379BC0 0x3787C0 0x378860 0 0x114920 0xC42E0
//	dispatcher sender         shim+0x4DECD0  0xFCD80 0xFAD50 0xFAEA0 0xFAFA0 0xFB070 0xFB190
//	InitCore connector        shim+0x4E0DE0  0x370CD0 0x36E8E0 0x36F010 0 0x36D3A0 0x36D990
//	browser remote            shim+0x4E0EC0  0x374D10 0x373A20 0x374260 0x374270 0x376860 0x376A30
//	HostInterface holder      shim+0x4E4EF0  0xFCD80 0xC42E0 0x223300 0x223310 ...
//
// provenance of each:
//
//   - launch channel / endpoint: bound by 0x35EA50 out of the pair 0x2098A0 =
//     CreateMessagePipe produced for 0x35D540. Both ends live in this process, so mojo routes
//     frames through its in-process queue and never calls WriteFile. That is why a launch leaves
//     no pipe write behind even when it is accepted.
//   - InitCore connector: proxy+0x30 (and proxy+0x60, the same pointer), parked by
//     0x21F756's `lea rbx,[rdi+0x30]`. This is the platform channel 0x208E30 built and the
//     spawned browser connected to, so its frames are the ones that show up as
//     `WRITE ... kind=pipe head=10 00 00 00 <len>`.
//   - dispatcher sender: proxy+0x88, used by 0x21E590 at 0x21e5fb, whose only send is
//     0xFAD50 (serialise + post through [shim+0x58A5A8]).
//   - browser remote: proxy+0x68, vtable shim+0x4E0EC0. Its slot 3 is 0x374270 and its slot 2 is
//     0x374260 — exactly the third hop of the launch send chain 0x1035C0 -> 0x203090 -> 0x374270
//     -> 0x373C40. No other object in the process carries that pair, so this is the class the
//     launch is supposed to travel on.
//
// The delivery decision itself is a chain of four predicates, all of which the self-hosted host
// already passes:
//
//	0x374270 -> 0x373C40  add rcx,0x1d0 ; call 0x24D920   sequence ownership; 1 means continue
//	0x373C40              cmp byte [rsi+0x178],1 ; jne   continue when the byte is NOT 1
//	0x3715B0              mov rcx,[rcx+0x10] ; add rcx,0x60 ; jmp 0x378860
//	0x378860              call 0x378890 ; returns 1 when 0x378890 returned 0
//	0x378890              bit 0 of [channel+0xF8] set -> result 2 (drop); bit 0 of
//	                      [channel+0xF9] set together with a non-null [channel+0x10] -> result 0
//	                      with [rsp+0x2c]=1 (drop); otherwise 0x378b20 -> 0x209970 sends.
//
// So `send result=1` proves the frame was handed to mojo, and nothing more. Reading it as "the
// browser got the request" is the mistake this file exists to prevent: on the CreateMessagePipe
// pair the same value is produced because the peer is in the same process, while the browser on
// the other end of the platform channel sees nothing.
const (
	// LaunchChannelVTable is the client the launcher sends through.
	LaunchChannelVTable = 0x4E0E70

	// LaunchChannelSendOffset is the trampoline the launcher reaches through the channel.
	LaunchChannelSendOffset = 0x3715B0

	// LaunchEndpointVTable is the object 0x3715B0 picks out of the channel.
	LaunchEndpointVTable = 0x4E0F10

	// LaunchEndpointSendOffset is the endpoint's own send slot; it wraps 0x378890.
	LaunchEndpointSendOffset = 0x378860

	// DeliveryPredicateOffset is the function that decides drop versus send.
	DeliveryPredicateOffset = 0x378890

	// DeliveryDropFlagOffset is the byte inside the endpoint whose bit 0 means "drop".
	DeliveryDropFlagOffset = 0x0F8

	// DeliveryStickyFlagOffset is the byte that remembers a previous 9/0x10 result.
	DeliveryStickyFlagOffset = 0x0F9

	// MojoSendOffset is where an accepted frame finally goes.
	MojoSendOffset = 0x209970

	// InitCoreConnectorVTable is the platform channel InitCore built and the browser joined.
	InitCoreConnectorVTable = 0x4E0DE0

	// DispatcherSenderVTable is proxy+0x88, the object 0x21E590 sends through.
	DispatcherSenderVTable = 0x4DECD0

	// DispatcherSendOffset is the only send 0x21E590 performs: serialise, then post through
	// [shim+0x58A5A8].
	DispatcherSendOffset = 0xFAD50

	// BrowserRemoteVTable is proxy+0x68; its slots 2 and 3 are 0x374260 / 0x374270.
	BrowserRemoteVTable = 0x4E0EC0

	// HostInterfaceHolderVTable is the inline holder at proxy+0x50.
	HostInterfaceHolderVTable = 0x4E4EF0
)

// ChannelNote records why a successful send is not a delivery.
//
// Binding the platform channel by hand splits cleanly in two, and the split is measured
// (PLATBIND=2 versus =4 in the harness, one run each):
//
//   - 0x24C560 (wrap) accepts a handle whose other end is in the browser. It moves the value
//     into holder+0x10 and derives a runtime context for holder+0x18, after which host+0x30 is
//     the cross-process handle and host+0x38 is that context. 0x35D540 then skips its own
//     0x2098A0 pair entirely (0x35D5DB tests +0x30), the run completes with no fault at all, and
//     the manager task body still fires once. So the handle is not the problem.
//   - 0x35EA50 (bind) dies on the same handle, twice over. 0x24C600 reads holder+0x10, clears it
//     at 0x24C686 after copying the value onto its own frame, then hands it to
//     0x36C5B0 -> 0x36C870 -> 0x377400 to build the endpoint. What arrives there is the raw
//     HANDLE number, and the endpoint constructor dereferences it as an object: 0x125EC8 is
//     `cmp dword [rdi+0xc],2` and 0x12523C is `mov rax,[rdi] ; mov rax,[rax]`, both faulting with
//     rdi equal to the handle value itself (0x2F8 and 0x308 in two runs). The stack proves the
//     path: 0x24C78D <- 0x374D20 <- 0x373755 <- 0xE7F8A <- 0x2032A7 <- 0x2044BA <- 0x20342E.
//
// The damage is therefore twofold and easy to misread as one thing. Bind does not merely fail:
// because 0x24C686 already emptied holder+0x10, the failed bind leaves host+0x30 and host+0x28
// both zero, so the later 0x35D540 finds nothing set and builds its own CreateMessagePipe pair
// over the top. A run that simply retries the wrap afterwards keeps +0x30 occupied and 0x35D540
// stays out of the way, which is the honest state to measure next: cross-process channel present,
// bind absent, no renderer.
const ChannelNote = "launch 走的是 0x2098A0 = CreateMessagePipe 造的同进程管道对（通道 vtable shim+0x4E0E70、" +
	"端点 shim+0x4E0F10）：mojo 在同进程两端之间走内存队列，不落 WriteFile，0x209970 返回 OK，" +
	"于是 0x378890 返回 0、0x378860 返回 1，表现为 `send result=1`，但浏览器什么都收不到。" +
	"真正连浏览器的是 InitCore 建的平台通道（proxy+0x30 / proxy+0x60，vtable shim+0x4E0DE0，其帧才是 " +
	"`WRITE kind=pipe head=10 00 00 00`）与 browser remote（proxy+0x68，vtable shim+0x4E0EC0，" +
	"槽 2/3 正是 0x374260/0x374270，即 launch 发送链的第三跳）。可投递的类只有最后这一族。" +
	"手工绑定这条平台通道时两半步分开：0x24C560（wrap）能吃「另一端在浏览器手里」的句柄，" +
	"把值搬进 holder+0x10、在 holder+0x18 派生出运行时上下文，之后 host+0x30 就是那个跨进程句柄、" +
	"host+0x38 是上下文，0x35D540 因 +0x30 非空整段跳过，整轮零 fault、任务体照旧命中一次 —— 句柄不是问题。" +
	"而 0x35EA50（bind）在同一句柄上必死：0x24C600 读出 holder+0x10，在 0x24C686 把它清零后交给 " +
	"0x36C5B0 -> 0x36C870 -> 0x377400 造端点，端点构造器把那个值当对象解引用（0x125EC8 是 " +
	"`cmp dword [rdi+0xc],2`、0x12523C 是 `mov rax,[rdi] ; mov rax,[rax]`），两次运行里 rdi 都等于" +
	"句柄值本身（0x2F8、0x308），栈是 0x24C78D <- 0x374D20 <- 0x373755 <- 0xE7F8A <- 0x2032A7 <- " +
	"0x2044BA <- 0x20342E。更麻烦的是它不只失败：0x24C686 已经把 holder+0x10 清空，失败的 bind 留下 " +
	"host+0x30 与 host+0x28 同时为 0，于是后面 0x35D540 找不到任何已设字段、又自建一对 CreateMessagePipe " +
	"把它盖掉；事后重做一次 wrap 能让 +0x30 保持占用、0x35D540 不再插手，那才是接下来该量的状态：" +
	"跨进程通道在、bind 缺失、没有 renderer。"
