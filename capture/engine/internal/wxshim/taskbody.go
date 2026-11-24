package wxshim

// The task body: the one function that performs the whole official bring-up.
//
// Every earlier attempt at starting an applet from outside Weixin.exe replayed slices of the
// sequence by hand -- build a message pipe here, bind a host there, call InitCore afterwards --
// and each attempt ended with the same shape of failure: the objects existed, `launch` returned
// true, and the browser never saw a request. The reason is that the shim runs this sequence as a
// SINGLE function off a posted task, and the steps share state that only that function's frame
// carries. Replaying them out of order produces a channel pair that nobody ever dispatched.
//
// The body is TaskBodyOffset = 0x1B8370, and its argument contract is:
//
//	rcx = this = the browsing service (the object GetBrowsingService returns)
//	rdx = runtime path as a folly::fbstring -- the PRODUCT directory, not the runtime directory:
//	      the shim appends L"\\runtime\\WeChatAppEx.exe" itself, and it reads the value as a WIDE
//	      string, so an ASCII buffer becomes mojibake and the appended template never expands
//	r8d = flag (0 in the shipped path)
//	r9  = one extra pointer (null in the shipped path)
//
// What the body does, in order, read out of its own disassembly:
//
//	0x1B8381  mov rbx,r9 / mov ebp,r8d / mov rsi,rdx / mov rdi,rcx
//	0x1B8432  cmp qword [rdi+0x38],0      -- a launcher context already exists: log and bail out
//	0x1B8517  lea rcx,[rdi+0x48]          -- runtime path copied into svc+0x48
//	0x1B8523  new(0x1E8) / 0x21D5E0       -- build the launcher context, store it at svc+0x38
//	0x1B8570  svc+0x38+0x158              -- second half of that same context
//	0x1B861E  0x2098A0                    -- CreateMessagePipe: a same-process pair
//	0x1B8650  0x1BBB20                    -- wrap+bind ONE end onto the applet host holder
//	0x1B86B9  0x21E590                    -- dispatch the OTHER end towards the browser
//	0x1B86E7  0x21E720                    -- InitCore: build the platform channel, spawn the browser
//	0x1B871F  0x241320                    -- build the applet host and run its own bring-up
//
// Two consequences matter for a self-hosted launcher:
//
//  1. Calling the body reproduces the shipped ordering exactly, including the step that hands the
//     pipe end to the browser. A host built by 0x35D540 alone (the harness's earlier route) never
//     gets that dispatch, so its `host+0x48` sender talks into a local pipe with no peer: mojo
//     answers MOJO_RESULT_OK and the frame goes nowhere.
//  2. The body cannot run on a bare thread. 0x241320 starts with 0x1D4220, which is a Chromium
//     DCHECK on [TLS block + 0x160] -> [node] -> [0] being non-null: the calling thread must carry
//     an installed task runner. Without that seed the body stops at 0x1D4246 with
//     0x80000003. A node holding one refcounted object is enough, because 0x241391 only reads
//     [node] and takes a reference -- it never calls a virtual method on it.
const (
	// TaskBodyOffset is the entry of the posted task that performs the full bring-up.
	TaskBodyOffset = 0x1B8370
	// TaskBodyLauncherContextOffset is svc+0x38, the launcher context the body installs and the
	// sole gate 0x241320 tests before it will build an applet host.
	TaskBodyLauncherContextOffset = 0x038
	// TaskBodyRuntimePathOffset is svc+0x48, where the body copies the product directory it was
	// given. Note this is a folly::fbstring, so the wide-string rule applies.
	TaskBodyRuntimePathOffset = 0x048
	// TaskBodyRuntimePathTail is svc+0x38+0x158: the tail of the launcher context the body fills.
	TaskBodyRuntimePathTail = 0x158
	// TaskBodyPipeCallOffset is the CreateMessagePipe call inside the body.
	TaskBodyPipeCallOffset = 0x1B861E
	// TaskBodyBindCallOffset is where the body wraps the first pipe end onto the host holder.
	TaskBodyBindCallOffset = 0x1B8650
	// TaskBodyDispatchCallOffset is where the body hands the second pipe end to the browser. This
	// is the step no manual replay reproduces, and the reason a hand-built host never reaches the
	// peer.
	TaskBodyDispatchCallOffset = 0x1B86B9
	// TaskBodyInitCoreCallOffset is the InitCore call inside the body.
	TaskBodyInitCoreCallOffset = 0x1B86E7
	// TaskBodyBuildHostCallOffset is where the body builds the applet host and brings it up.
	TaskBodyBuildHostCallOffset = 0x1B871F

	// TaskGuardOffset is 0x1D4220: the runner DCHECK the body trips first. It reads
	// [TLS block + 0x160] and then [that], and fast-fails at 0x1D4246 when either is null.
	TaskGuardOffset = 0x1D4220
	// TaskGuardFailOffset is the int3/ud2 pair the DCHECK lands on.
	TaskGuardFailOffset = 0x1D4246
	// TaskRunnerChainOffset is the TLS field the DCHECK reads: a node whose first qword is a
	// refcounted object and whose second qword links the previous node.
	TaskRunnerChainOffset = 0x160
	// TaskRunnerInstallOffset is 0x1D4280, the shim's own installer for that chain. It writes
	// node[0] = object, node[+8] = previous head, [block+0x160] = node.
	TaskRunnerInstallOffset = 0x1D4280
)

// TaskBodyNote explains the ordering constraint and the three crash sites that are recoverable
// when a partially built context reaches them, so a reader does not re-derive it from probing.
const TaskBodyNote = "任务体 shim+0x1b8370 是官方唯一把整条链串起来的函数（rcx=svc，rdx=runtime_path 的 " +
	"folly::fbstring，r8d=flag，r9=额外指针）：0x1b8432 发现 svc+0x38 已有启动上下文就退出；0x1b8523 new(0x1E8) " +
	"建上下文存进 svc+0x38；0x1b861e 0x2098A0 建 CreateMessagePipe 同进程管道对；0x1b8650 0x1BBB20 把一端 " +
	"wrap+bind 到 applet host holder 上；0x1b86b9 0x21E590 把另一端分派给浏览器（这一跳是手工重放永远做不到的，" +
	"也是自建 host 的 host+0x48 只写进无对端本地管道、mojo 回答 MOJO_RESULT_OK 却没人收到的原因）；0x1b86e7 " +
	"0x21E720 InitCore 建平台通道并 spawn 浏览器；0x1b871f 0x241320 建 applet host 并跑它自己的 bring-up。" +
	"两条硬约束：一是 rdx 必须是产品目录且必须是宽字符 —— shim 自己追加 L\"\\runtime\\WeChatAppEx.exe\"，" +
	"喂 ASCII 会把它按双字节读成乱码、{} 模板永不展开；二是任务体不能跑在裸线程上，0x241320 第一句 " +
	"0x1D4220 是 Chromium 的 runner DCHECK，要求 [TLS block+0x160]→[node]→[0] 全非空，缺种子就停在 0x1D4246 " +
	"报 0x80000003；补一个「带 refcount 的普通对象 + 一个 node」就够，因为 0x241391 只读 [node] 并 addref，" +
	"不调任何虚方法。" +
	"一处更正：host+0x48 那条并不是写向无人读取的本地管道。在 harness 里给 shim 自己的 " +
	"WriteFile IAT 槽（shim+0x58BBD8）装原生跳板后，每次 launch 都会实测到一次写入：r8=0x70、" +
	"缓冲头 10 00 00 00 / 70 00 00 00 / 18 00 14 00，即一个带 duplicate-handle 字段的完整 112 " +
	"字节 mojo 帧；句柄名是 mojo.<harness-pid>.<counter>.<random>，与官方同形；紧接着 " +
	"PeekNamedPipe 报 pending=0。两处更正：pending=0 只说明这个句柄自己不收，不说明谁读走了；" +
	"同一句柄上 GetNamedPipeServerProcessId 返回我们自己的 pid，这对 Mojo message pipe 是正常的：" +
	"server 端由创建者持有、client 端交给对端。真正要问的是浏览器有没有 client 端，而它确实有 —— " +
	"按名字遍历句柄表能在两个进程里都解析出这条 launch 管道，harness 持 server 端、浏览器持 client " +
	"端，各一个。所以交接不是缺陷。剩下的是浏览器看起来没读：在浏览器里数 NtReadFile（Chromium " +
	"走 ntdll，不是 ReadFile）整轮为 0，flue+0x4B9CC02 与 flue+0x3D44650 也一次都不触发。但单看 " +
	"NtReadFile 说服力有限：Chromium 的重叠读只武装一次、之后靠 NtRemoveIoCompletion 收完成，" +
	"在探针挂上之前就武装好的读是看不见的，所以下一次该测的是完成路径。"
