package wxshim

// The applet command surface, enumerated slot by slot.
//
// The applet host holds one command object at host+0x48 (vtable shim+0x4DEE00, built by bind at
// shim+0x35EAE6 through 0x102780). Its 39 slots are the complete set of messages this side can send
// toward a running WMPF browser: every slot function loads its message id into edx immediately
// before calling 0x204E00 to assemble the frame, so the ids can be read out of the image without
// running anything (idslots.py).
//
// This matters because the whole renderer problem reduces to "which of these do we send". Every
// child spawn in the shipped tree happens inside the applet-webview domain flue+0x2C4F130, and that
// domain's inbound dispatch compares against a fixed constant list. Eleven of the ids below are that
// list:
//
//	shim slot  browser constant  relation
//	[19] 0x1D967E29   0x1D967E28   +1 (request/response pair)
//	[23] 0x372DB0E3   0x372DB0E2   +1
//	[25] 0x510E6C53   0x510E6C52   +1
//	[26] 0x35F0FB1B   0x35F0FB1B   same  -> flue+0x2EAF830 ("Reload", webview_id, session)
//	[28] 0x112B74F5   0x112B74F5   same
//	[29] 0x159A4300   0x159A4300   same  -> the JS delivery that creates a renderer
//	[31] 0x33DEDAA3   0x33DEDAA3   same
//	[32] 0x4DFAB46C   0x4DFAB46C   same
//	[33] 0x24BD3484   0x24BD3484   same
//	[36] 0x450C7366   0x450C7365   +1
//	[37] 0x10CC311D   0x10CC311C   +1
//
// So the host is not short of a launcher: it is short of the entire webview conversation. Our build
// sends slot 10 (0x4AB78011, whose handler only answers with a fixed status code) and nothing else,
// while the shipped browser is fed roughly 1250 inbound messages in the first half minute of its
// life and enters the webview domain 122 times.
//
// Slots 0/12/18 share 0x0FCD80 and answer 0x10 -- those are the "not implemented / no reply" stubs,
// and slot 11 is null, so 35 slots carry real commands.

// CommandSlot is one method of the applet command object.
type CommandSlot struct {
	Slot   int    // index into vtable shim+0x4DEE00
	Offset uint32 // function RVA in wmpf_host_export_x64.dll
	MsgID  uint32 // message id loaded into edx before the assembler call
	Domain bool   // true when the browser handles this id inside the applet-webview domain
}

// CommandTable is the enumerated command surface of the applet host.
var CommandTable = []CommandSlot{
	{Slot: 0, Offset: 0x0FCD80, MsgID: 0, Domain: false},
	{Slot: 1, Offset: 0x1027A0, MsgID: 0x68B6DD3E, Domain: false},
	{Slot: 2, Offset: 0x102930, MsgID: 0x6FB14838, Domain: false},
	{Slot: 3, Offset: 0x102A70, MsgID: 0x54E70980, Domain: false},
	{Slot: 4, Offset: 0x102BA0, MsgID: 0x383572A2, Domain: false},
	{Slot: 5, Offset: 0x102D40, MsgID: 0x174B9FFB, Domain: false},
	{Slot: 6, Offset: 0x102F30, MsgID: 0x7FE8D4E8, Domain: false},
	{Slot: 7, Offset: 0x1030E0, MsgID: 0x2890E6A0, Domain: false},
	{Slot: 8, Offset: 0x103280, MsgID: 0x2273668B, Domain: false},
	{Slot: 9, Offset: 0x1033C0, MsgID: 0x6F4E1CF8, Domain: false},
	{Slot: 10, Offset: 0x1035C0, MsgID: 0x4AB78011, Domain: false},
	{Slot: 11, Offset: 0, MsgID: 0, Domain: false},
	{Slot: 12, Offset: 0x0FCD80, MsgID: 0, Domain: false},
	{Slot: 13, Offset: 0x103CC0, MsgID: 0x7D5F9ACC, Domain: false},
	{Slot: 14, Offset: 0x103DE0, MsgID: 0x23381AB7, Domain: false},
	{Slot: 15, Offset: 0x104030, MsgID: 0x248F4CD1, Domain: false},
	{Slot: 16, Offset: 0x104170, MsgID: 0x19F9E149, Domain: false},
	{Slot: 17, Offset: 0x1043C0, MsgID: 0x6DB57BDB, Domain: false},
	{Slot: 18, Offset: 0x0FCD80, MsgID: 0, Domain: false},
	{Slot: 19, Offset: 0x105220, MsgID: 0x1D967E29, Domain: true},
	{Slot: 20, Offset: 0x1054B0, MsgID: 0x5049E11F, Domain: false},
	{Slot: 21, Offset: 0x1055A0, MsgID: 0x7221C907, Domain: false},
	{Slot: 22, Offset: 0x1056F0, MsgID: 0x05505C71, Domain: false},
	{Slot: 23, Offset: 0x105890, MsgID: 0x372DB0E3, Domain: true},
	{Slot: 24, Offset: 0x105A30, MsgID: 0x523B97C2, Domain: false},
	{Slot: 25, Offset: 0x105B20, MsgID: 0x510E6C53, Domain: true},
	{Slot: 26, Offset: 0x105C10, MsgID: 0x35F0FB1B, Domain: true},
	{Slot: 27, Offset: 0x105D00, MsgID: 0x0F0D07A3, Domain: false},
	{Slot: 28, Offset: 0x105E00, MsgID: 0x112B74F5, Domain: true},
	{Slot: 29, Offset: 0x105F00, MsgID: 0x159A4300, Domain: true},
	{Slot: 30, Offset: 0x106050, MsgID: 0x62BF775C, Domain: false},
	{Slot: 31, Offset: 0x106150, MsgID: 0x33DEDAA3, Domain: true},
	{Slot: 32, Offset: 0x106300, MsgID: 0x4DFAB46C, Domain: true},
	{Slot: 33, Offset: 0x1063F0, MsgID: 0x24BD3484, Domain: true},
	{Slot: 34, Offset: 0x106540, MsgID: 0x44ED63D9, Domain: false},
	{Slot: 35, Offset: 0x106630, MsgID: 0x6C85316A, Domain: false},
	{Slot: 36, Offset: 0x106720, MsgID: 0x450C7366, Domain: true},
	{Slot: 37, Offset: 0x1068B0, MsgID: 0x10CC311D, Domain: true},
	{Slot: 38, Offset: 0x1069C0, MsgID: 0x2212D104, Domain: false},
}

// WebviewDomainIDs is the constant list the browser compares inbound ids against inside
// flue+0x2C4F130, the domain that spawns renderers.
var WebviewDomainIDs = []uint32{
	0x1D967E28, 0x372DB0E2, 0x510E6C52, 0x35F0FB1B, 0x112B74F5, 0x159A4300,
	0x33DEDAA3, 0x4DFAB46C, 0x24BD3484, 0x450C7365, 0x10CC311C,
}

// CommandSurfaceNote records what the enumeration settles and what it rules out.
const CommandSurfaceNote = "applet 命令面全表（idslots.py 逐个槽扫 mov edx,imm32）：命令对象 vtable " +
	"shim+0x4DEE00 共 39 槽，槽 0/12/18 共用 shim+0x0FCD80 且只答 0x10（空实现桩），槽 11 为空，" +
	"其余 35 槽各带一个消息 id。其中 11 个 id 正是浏览器 applet-webview 域 flue+0x2C4F130 的" +
	"分派常量：槽 19/23/25/36/37 的 id 比浏览器常量 +1（请求/应答对），槽 26/28/29/31/32/33 的 id " +
	"与浏览器常量完全相同（同一方法）。槽 26 = 0x35F0FB1B 在浏览器侧落到 flue+0x2EAF830，日志字面量是 " +
	"\"Reload\"、\", webview_id=\"、\", session=\"；槽 29 = 0x159A4300 就是投递 JS 的那条，而 " +
	"flue+0x29D3700（RenderProcessHostImpl::Init，render_process_host_impl.cc:0x706）正是在处理它时" +
	"拉起渲染进程。⇒ 宿主不缺启动器，缺的是整场 webview 会话：我们的构型只发过槽 10 " +
	"(0x4AB78011，其 handler 只回固定状态码)，而官方浏览器头半分钟被喂约 1250 条入站消息、进 webview 域 " +
	"122 次。这也解释了 host+0x48 在两边为何完全同构（vtable、[h48+8] == host+0x28、remote " +
	"vtable shim+0x4E0EC0 均一致）却一个渲染器都不出：结构没问题，命令流是空的。"
