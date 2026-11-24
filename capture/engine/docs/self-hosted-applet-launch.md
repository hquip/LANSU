# 自研 WMPF 宿主：applet 拉起链路的落地状态

本文记录到 Round 8 为止，capx 里「自研宿主」（不启动官方 `Weixin.exe`，只用
`D:\wmpf_portable\runtime*` 里的 `WeChatAppEx.exe` + `flue.dll`）已经打通了什么、
还差什么。所有结论都有实测支撑，实验脚本在 `D:\Temp\baisha`。

## 已经跑通并落进代码的部分

| 能力 | 位置 | 证据 |
| --- | --- | --- |
| 运行时发现 / 自包含性判定 | `internal/wxhost/discover.go` | 13 个二进制导入表全量解析，无一个 import 微信主目录 |
| mojo 平台通道（双工命名管道） | `internal/wxhost/mojo_windows.go` | `0x40080003` / `0x0000000E`；宿主确实写入 80 字节引导帧并在 `ReadFile` 上等待 |
| invitation 自动回灌 | `Options.ReplayInvitation` + `maybeReplay` | 回灌 112 字节官方 invitation 后 `verdict=browser_init`，出现 gpu + network 子进程、9223 监听 |
| Unpin 静态补丁 | `internal/wxhost/unpin.go` | `0x1a4bf20: 48 83 7E 68 00 0F 84 7C 01 00 00 → E9 7D 01 00 00 90 90 90 90 90 90`；寿命 11.1s → >30s，零注入 |
| 加密门禁补丁 | `internal/wxhost/gate.go` + `encrypt.js` | `80 7F 37 00 → EB 08 90 90`，字节级往返可逆 |
| iLink 建实例 | `internal/wxhost/ilink.go` + `ilink.js` | 单调 `flue!0x2646b80` 即拉起 `--utility-sub-type=flue.mojom.ILinkServiceHost`，container 达到官方形态 |
| iLink 发送 | 同上（`phase=emitted`） | `flue!0x2d0ad00` 正常返回，`ret` 非零、进程存活、utility 健在 |
| 截图 / 输入 | `internal/wxapp/` | 走 CDP（宿主无可见窗口，GDI 路径不可用） |

## applet 拉起链路：已知的完整静态链条

```
iLink 对端回消息
      ↓  vtable 派发（LaunchResult 无静态 callers）
applet::AppletEventDispatch::LaunchResult        flue!0x2d0b200
      ↓  lea rcx,[flue+0xDCB74C8]  ← this = AppletRuntimeManager 单例
applet::AppletRuntimeManager::LaunchAppletInternal  flue!0x2d30a90
      ↓  （app_id 已在 map 里则直接复用，否则走"未找到"路径 0x2d30c96）
applet::AppletRuntime::ParseInitConfig()          flue!0x2d13410
      ↓
applet::AppletManager::Init(AppletInitConfig*)    flue!0x2d6a070
      ↓
WebContents / RenderProcessHost → renderer（带 --wmpf-render-type=7）
```

`--wmpf-render-type=7` 由 `flue!0x2633e90`（`AppendExtraCommandLineSwitches`）在
`process_type == "renderer"` 时追加；renderer 侧 `flue!0x35defd0` 只把它读进对象
`+8`。所以给 browser 传这个开关没有任何效果。

## 剩下的唯一缺口

`LaunchAppletInternal(this, &fbstring(app_id), config, opts)` 的 **第三个参数不是
普通结构体，而是 `base::Value` 的字典变体**：

```
02d30d11  cmp byte ptr [rbx + 0x18], 6      ; rbx = r8 = config，tag 必须 == 6 (DICT)
02d30d15  …  jne 0x182d32c38               ; 否则跳过整个 BuildInitConfig 分支
02d30d20  lea rax,[0xc57f66f "isMiniGame"]
02d30d3a  mov rcx, rbx ; call 0x184fcecd0   ; DictionaryValue::FindKey("isMiniGame")
02d30d53  cmp byte ptr [rax + 0x18], 1      ; 取到的值 tag 必须 == 1 (BOOLEAN)
```

用全零缓冲区当 config 调用时，进程在 `0x2d30c96` 之后的 `BuildInitConfig` 段
fast-fail（`0xC00000FF` = `STATUS_INVALID_FAST_FAIL_CODE`，`int 29h` 且 fail code
不被识别）。同一路径上还要读 `nick_name` / `versionType` / `appType` /
`parent_hwnd` / `isPerLoad` / `is_reload` 等键。

因此下一步需要：

1. 在宿主进程内用 Chromium 自己的构造函数造一个 `base::Value::Dict`，把上述键补齐
   （或者直接调用 `flue!0x2d30a90` 上游的 `BuildInitConfig` 让它自己组装）；
2. `opts`（第四参，`0x28` 字节）与两个栈参数按 `LaunchResult` 的调用形状填；
3. 再调 `LaunchAppletInternal`，观察 `AppletManager::Init` 是否命中、renderer 是否出现。

## 便捷工具（本地，不在仓库里）

- `xcallers.py <hex_rva>`：`call rel32` 反查调用者
- `needle_refs.py <dll> <hex_off>`：RIP-relative xref + `.pdata` 属主
- `flue_disasm.py <rva> <end>`：从函数入口反汇编并解析字符串操作数
- `vt_dump2.py <rva>`：dump vtable slot 表
- `emit_watch.py` / `bisect_launch.py`：在自研宿主里跑 ensure/gate/emit/launch 并
  用 int3 逐点二分（fast-fail 看不见，只能这样定位）
- `mgr_probe.py`：读官方浏览器里 `flue+0xDCB74C8` 的单例状态

## 一处已被证伪的历史结论

早期记录里说「在官方浏览器里直接调 `flue!0x2d0ad00`（emit）会拉起 2 个 renderer」。
Round 7 复现失败：把同一份 emit 打进官方 root 会让它直接消失，且没有任何
`--type=` 子进程产生。所以「自研只差最后一步」这个说法不能再用作依据，renderer
只能从 `LaunchAppletInternal` 这条链产生。

## Round 8 findings: the shim launcher's wall is the mojo binder

### Off-pump calls are mandatory
`Interceptor.attach` installed from inside another Interceptor callback never
fires, and calling into Chromium *from* the `PeekMessageW` hook trips its
re-entrancy guard: the callee is fast-failed (`0xC00000FF`) before its first
instruction runs. Proof: the same call from a Frida timer thread yields a
different exit code (`0xC0000409`) and the hooks fire. Every deep `flue.dll`
call must be issued from a `setTimeout` thread, never from the pump callback.

Spots must be resolved against the *right module*. `LaunchProcessAndApplet`
(`0x35E2F0`), the holder ctor (`0x35EA50`) and the binder (`0x24C600`) live in
`wmpf_host_export_x64.dll`, not `flue.dll`. Hooking `flue.base + RVA` matches
nothing and fails silently.

### Verified call chain into the shim launcher
```
shim!0x35E2F0 fbs LaunchProcessAndApplet(svc, &fb(app_id), &fb(opts), remote=false,
                                         &out, &out2)
  0x35E327  cmp qword [svc+0x30], 0        ; either of these non-null lets it proceed
  0x35E32E  cmp qword [svc+0x28], 0
  0x35E339  lea rcx, [svc+0x20] / call 0x35EA50   -> applet-host holder ctor
  0x35EA50    cmp qword [rcx+0x28], 0      ; i.e. [svc+0x48] must be 0, else skip
  0x35EAC6    call 0x24C600                -> mojo binder for
                                               "applet.mojom.AppletEventInterface"
  0x35EACB    test al, al / je 0x35EB02    ; binder false -> holder never stored
  0x35E346  test bpl, bpl / je 0x35E37A    ; remote==false -> local path
  0x35E37A    call 0x1CD6C0                -> build config from opts JSON
  0x35E396    call 0x1027A0                -> local launch (no CreateProcessW)
```

### Live trace of one launch
```
ENSURE 0x63ec003e6680 glob=0x63ec006e2e40 a8=0x63ec007b1600 a28=0x63ec003e6680
SHIM 0x7fff32170000 svc=0x1d60000bc000 s28=0x1d60000583c0 s30=0x1d60000781e0
HOOK S35e2f0 / S35ea50 / S24c600 / S1027a0
LCALL svc=0x1d60000bc000 app=0x172f6cc58b0 opts=0x172f6c8c0
S35e2f0   <- entered
S35ea50   <- holder ctor entered
S24c600   <- binder entered
(no S1027a0, process fast-fails)   code=0xC00000FF
```
So `EnsureILinkService` succeeds, the holder ctor is reached, and the binder is
entered — then the process dies inside it. `0x1027A0` (the local launch body) is
never reached.

### Why the binder fails
`0x24C600` needs `[rcx+0x10]` non-null (it reads `r15 = [rcx+0x10]` at
`0x24C62D` and bails to `0x24C79F` when zero). `rcx` is `svc+0x20`, so the
required field is `[svc+0x30]`, which our host does populate
(`0x1d60000781e0`). Past that it builds a `0x1F8`-byte request, copies the
`pending_receiver`, and hands `applet.mojom.AppletEventInterface` to the
interface endpoint registry. In our host there is no applet-host process to
receive that endpoint, so the CHECK fails and the callee fast-fails.

### Ranked next moves
1. Register an `applet.mojom.AppletEventInterface` endpoint that exists in-process
   (a stub implementation) before calling the launcher, so the binder finds a
   live receiver instead of dying.
2. Spawn the applet host utility first and let the binder route to it — the same
   mechanism `EnsureILinkService` uses to spawn `flue.mojom.ILinkServiceHost`.
3. Compare `svc+0x30` and the interface registry between the official browser and
   ours at the moment of a real launch (needs a human to open a mini program).

### Confirmed dead ends
- Frida spawn gating: `not yet supported on this OS` (Windows).
- Killing a renderer does not make the official browser rebuild it; restarting
  the browser does not run the applet chain (a real applet open is required).
- Calling `emit` in the official browser kills its root and spawns nothing, so
  the earlier "official emit spawns renderers" note cannot be reproduced.
- `LogMessage` (`flue!0x185812CA0`) hooks that do file I/O always end in
  `0xC0000409` — re-entrancy. Use plain memory writes or avoid it.

### Forcing the binder reveals the rest of the chain is intact
Patching the single `call 0x24C600` site (`shim+0x35EAC6`, bytes `e8 35 db ee ff`)
to `b0 01 90 90 90` (`mov al,1; nop*3`) lets the launcher skip the interface
negotiation. Traced result:

```
BINDER was=e8 35 db ee ff
BINDER faked
LCALL svc=0x4670000bc000 app=0x16822db0010 opts=0x1681474b060
S35eacb  <- tested result, took the success edge
S35e346  <- remote flag false
S35e37a  <- local path
S1cd6c0  <- config built from the options JSON
S1027a0  <- local launch body entered
S102811 / S102824 / S102829 / S102843 / S10285e / S1028c0 / S1028c5
S1028d4 / S1028dc / S1cd740   <- local body ran to its tail and returned
S35e39b  <- launcher continued
S1e94b0  <- log severity gate
```

The entire local launch path completes. So the shim's own launcher is *not*
broken in our process: it builds `AppletInitConfig`, publishes the applet-host
holder, and runs the local body. What it cannot do is negotiate
`applet.mojom.AppletEventInterface` via `0x24C600`, because the interface
endpoint registry has no applet-host receiver in a browser we started alone.

Note the local body contains no `CreateProcessW`: it drives
`AppletRuntimeManager` in-process. A renderer therefore has to come from the
`AppletManager::Init` -> `WebContents` path, not from the shim launcher.

### The one remaining hard dependency
`applet.mojom.AppletEventInterface` (string at `flue.dll` offset `0xc565bd0`)
must have a live receiver before the holder can be published. Candidate service
names present in the binary: `applet.mojom.AppletRuntimeHost`,
`applet.mojom.PlayableRuntimeHost`, `applet.mojom.HostInterface`,
`applet.mojom.AppletRuntime`, `flue.mojom.AppletRenderFrame`,
`applet.mojom.WebviewManagerInterface`, `applet.mojom.OSRInputInterface`.
`utility-sub-type` appears exactly once (`0xc31a360`), so utility routing is
string-driven, the same way `EnsureILinkService` spawns
`flue.mojom.ILinkServiceHost`.

### Stack size matters for deep calls
Chromium frames are deep enough that Frida's timer threads overflow:
the same call from `setTimeout` on a plain thread returns
`0xC0000028` (STATUS_BAD_STACK), while an explicit 8 MB
`CreateThread` stack reaches the same code and completes. Any deep
`flue.dll`/`shim` call should run on a thread created with
`CreateThread(NULL, 8<<20, ...)`.
