# capx — 顶级多层抓包工具（Go + Rust）

capx 是一个**独立的抓包/分析工具**（独立 Go 模块），可由浏览器、MCP 或其他 HTTP/gRPC 客户端调用。它把四层能力合一：

- **L3/L4 裸包**（TCP/UDP，gopacket）— Wireshark 看得到、Burp 看不到的层
- **L7 HTTP/S MITM**（自签 CA 解密）— Burp 的核心
- **进程内 Hook**（Frida，拿加密前明文）— 证书固定/自定义加密时的杀手锏
- **CE 式内存扫描**（Rust 引擎）— 数值/AOB/指针扫描、读写

完整设计见 [PROJECT_PLAN.md](./PROJECT_PLAN.md)。

## 现状（M1 已落地，可运行）

- `cmd/captured`：抓包守护进程，暴露 REST + SSE API（默认 `127.0.0.1:19091`）。
- `internal/model`、`internal/store`：统一数据模型 + 事件总线（SSE 扇出）。
- `internal/sniffer`：L3/L4 抓包接口；默认 stub，`-tags pcap` 启用 gopacket 实时抓 TCP/UDP + 流跟踪。
- `internal/memscan` + `native/memscan-rs`：默认 **Windows / Linux 有纯 Go 后端**（无需 FFI）。macOS 默认 `go build` 仍是 stub；`CGO_ENABLED=1` 时走 Mach VM 的 Go 后端（`task_for_pid`，需 root 或 task-port）；`-tags memscan_ffi` 用 Rust 引擎。
- **CE 式扩展**（Go 层，无需 FFI 引擎也部分可用）：值/AOB/字符串/位/分组/未知初值扫描、与首次扫描比较、撤销、表导入导出；CE 式地址表达式（`module+offset`、多级指针链 `[[base]+o]+o`）让地址表条目在 ASLR/重启后仍有效；模块列表；**"是什么改写了这个地址"硬件断点**（DR0–DR3）现已覆盖 **Windows（DebugActiveProcess+Set/GetThreadContext）、Linux（ptrace，PTRACE_GETREGS）与 macOS/amd64（Mach 异常端口 + `thread_set_state` 调试寄存器，opt-in `-tags machwatch`，需在 macOS 上验证）**，Windows/Linux 命中均带寄存器快照与反汇编出的指令；代码补丁/NOP/还原、目标内分配（code cave，**Windows `VirtualAllocEx`、Linux/amd64 ptrace 注入 `mmap`、macOS `mach_vm_allocate`**）、迷你汇编器（jmp/call/nop/ret/db 一键生成 detour）；指针扫描重扫过滤与指针图导出/复用。进程枚举覆盖 **Windows（Toolhelp32 快照 + 镜像路径/属主）、Linux（/proc）、macOS（sysctl KERN_PROC_ALL）**。
- `proto/capture.proto`：gRPC 接口规格（REST 与之一一对应）。**gRPC server 已实现**（`internal/grpcserver`，opt-in `-tags grpc`）：capx 不带 protoc 生成桩，而是在运行时用 `bufbuild/protocompile` 解析该 proto，经 `dynamicpb` 把每个 RPC 动态分发到与 REST 相同的 store/sniffer/内存引擎，并复用同一 token 鉴权。启动加 `-grpc 127.0.0.1:19092` 即可（需 `-tags grpc` 构建）。

M4–M7 已落地（能力因 build tag 而异）：HTTPS MITM、Frida Hook、内联改包（需 windivert/nfqueue）、跨层关联、Lua、Web 控制台。透明监听会同时开 UDP HTTP/3 MITM（quic-go 终止 QUIC，请求走同一套 HTTP 流水线）；WinDivert/iptables 会 DNAT TCP+UDP 以及 IPv6。HTTP/2 WebSocket 走 RFC 8441 Extended CONNECT（SETTINGS_ENABLE_CONNECT_PROTOCOL），上游不支持时回落到 HTTP/1.1 Upgrade。主动扫描未做。

## 构建与运行

capx 是独立 Go 模块（`lansu/captureengine`），所有命令在 `packet-capture/capx/` 目录下执行。

### 默认（纯 Go，无原生依赖）
```bash
cd packet-capture/capx
go build ./...
./captured -addr 127.0.0.1:19091
	curl http://127.0.0.1:19091/health
	```
	sniffer 为 stub。内存引擎：Windows/Linux 默认可用；macOS 需 cgo 或 `-tags memscan_ffi`。透明 80/443 重定向默认 **未编入**（需 `-tags windivert` / `-tags nfqueue`）。API 正常服务。

	### MCP（给 Claude / Cursor / Codex 等客户端使用）
	`cmd/capx-mcp` 是 stdio MCP 适配器，连已经在跑的 `captured` REST API（不内嵌守护进程）。先启动 `captured`，再把二进制配进客户端。
	```bash
	cd packet-capture/capx
	go build -o capx-mcp ./cmd/capx-mcp
	```
	环境变量：`CAPX_API`（默认 `http://127.0.0.1:19091`）、`CAPX_TOKEN` 或 `CAPX_TOKEN_FILE`（当前实例的 token 文件；未设置时才读取 `~/.capx/token`）、`CAPX_MCP_ACTIVE=1`（启用主动工具；具体策略仍以当前后端为准）。`capx-mcp.exe --version` 可核对适配器版本。小程序包扫描使用 `root`，文件读取使用 `dir` 和 `name`。Claude `.mcp.json` 示例：
	```json
	{
	  "mcpServers": {
	    "capx": {
	      "command": "F:/111/cursor/agent_ai/agent_ai/packet-capture/capx/capx-mcp",
	      "env": { "CAPX_API": "http://127.0.0.1:19091" }
	    }
	  }
	}
	```
		工具：REST 每个 `/api/*` 路由各一个 `capx_*` 工具，另加 `capx_api` 通用 GET/POST/DELETE。写内存、Frida、透明重定向、Intruder、ARP、小程序自动化等标了「需 CAPX_MCP_ACTIVE=1」。Repeater 默认允许 POST。没有主动扫描。没有 SSE 流订阅。

### 桌面应用（独立窗口，像 Burp）
`cmd/capx-desktop` 把控制台做成**独立桌面应用窗口**：双击启动即在进程内拉起
capx 后端并弹出一个无地址栏、无标签页的应用窗口（chromeless Chromium `--app`），
关闭窗口即退出。纯 Go、无 cgo；只要本机装了 Chrome / Chromium 或 Edge 即可。
Windows / Linux / macOS 均可 `go build ./cmd/capx-desktop`。
一键准备：Windows 写系统代理与证书（会清 PAC AutoConfigURL，退出还原）；Linux 用 Chromium NSS/`gsettings`；macOS 用钥匙串 + `networksetup`。Firefox 会尽量写 profile 下 `policies.json`（关 HTTP/3、装 CA），不是系统 NSS。
抓包浏览器三端都是独立 Chromium 窗口（`--proxy-server --disable-quic`，不改整机代理）。
透明 80/443：Windows 需 `-tags windivert` + 管理员 + WinDivert.dll；Linux 需 `-tags nfqueue` + root + iptables/**ip6tables**。默认 Windows 脚本 **不含** windivert。macOS 没有内核 divert，请用抓包浏览器。无 SNI 的 TLS 会尝试用原目的地址（IPv4/IPv6 NAT 表）。显式 MITM 代理启动时会在同一端口开 UDP HTTP/3 监听；有 WinDivert/nfqueue 时还会只 DNAT **UDP 443**（不抢 TCP），这样仅开系统代理、浏览器直连 QUIC 的流量也会进 MITM。没有内核 divert 的构建仍只能靠 `--disable-quic` / 策略关 HTTP/3。
Frida CLI：Windows 用 `scripts/build-windows.ps1`，Linux/mac 用 `scripts/build-unix.sh`，产物在 `dist/runtime/frida/`。
```bash
cd packet-capture/capx
go build -o capx-desktop ./cmd/capx-desktop
./capx-desktop                 # 自动选空闲端口并弹出应用窗口
./capx-desktop -proxy 127.0.0.1:18080   # 顺带自动开启 MITM 代理
```
找不到浏览器时不报错，会改为打印本机 URL 供手动打开；可用环境变量
`CAPX_BROWSER` 指定浏览器可执行文件路径。

### 启用 Rust 内存引擎（cgo）
需要 Rust 工具链 + C 编译器（Windows 用 MinGW-w64，Linux 用 gcc）。
```bash
# 1) 编译 Rust 引擎并暂存静态库到 native/memscan-rs/lib/
bash scripts/build-memscan.sh

# 2) 带 cgo 标签编译 Go（在 packet-capture/capx/ 目录下）
CGO_ENABLED=1 go build -tags memscan_ffi ./...
```

### 启用实时抓包（gopacket）
`gopacket` 已是本模块的正式依赖（见 `go.mod`），无需再手动 `go get`。编译期需要
pcap 头文件与导入库，运行期需要 Npcap(Windows) / libpcap(Linux)：

- **Linux/macOS**：`sudo apt-get install libpcap-dev`（或 macOS 自带），然后
  ```bash
  go build -tags pcap ./...
  ```
- **Windows**：需要 Npcap SDK（头文件 + 导入库）+ Npcap 运行时。手动方式：
  ```bash
  # SDK 解压后：
  CGO_ENABLED=1 CC=gcc \
    CGO_CFLAGS="-I<SDK>/Include" CGO_LDFLAGS="-L<SDK>/Lib/x64" \
    go build -tags pcap ./...
  ```

多个 tag 可叠加：`-tags "pcap memscan_ffi"`。其它可选 tag：`windivert`（Windows 内联改包）、`nfqueue`（Linux 内联改包 + 自动 iptables）、`grpc`（额外暴露 gRPC API，配合 `-grpc <addr>`）、`machwatch`（macOS/amd64 硬件断点，需 cgo，须在 macOS 上验证）。

### 在本机一键编译（Windows，含 Npcap 实时抓包）
本仓库不依赖 GitHub Actions 来产出可用的本机二进制；用下面的脚本在本机直接编译出
**pcap + Rust 内存引擎**的 `captured.exe`（默认脚本 **不含** WinDivert 透明重定向）：

```powershell
# 一次性安装工具链：
choco install golang mingw -y
rustup toolchain install stable-x86_64-pc-windows-gnu
rustup default stable-x86_64-pc-windows-gnu

# 编译（自动下载 Npcap SDK 到 packet-capture\capx\.npcap-sdk、编译 Rust 引擎、产出 dist\captured.exe）：
pwsh packet-capture\capx\scripts\build-windows.ps1
# 仅内存引擎、不要 pcap：
pwsh packet-capture\capx\scripts\build-windows.ps1 -Tags "memscan_ffi"
```

实时抓包还需安装 [Npcap 运行时](https://npcap.com/#download)（安装时勾选
“WinPcap API-compatible Mode”）。装好后运行：
```powershell
dist\captured.exe -addr 127.0.0.1:19091
# 浏览器打开 http://127.0.0.1:19091/ ；GET /api/ifaces 可列出可抓的网卡
```

## API 速览

| 方法 | 路径 | 说明 |
|------|------|------|
| GET  | `/health` | 状态、各后端是否启用 |
| GET  | `/api/ifaces` | 列出可抓的网卡（仅 `pcap` 构建；否则 501） |
| POST | `/api/captures` | 启动抓包 `{iface,filter,mode,max_raw}` |
| POST | `/api/captures/{id}/stop` | 停止抓包 |
| GET  | `/api/captures` | 列出抓包会话 |
| GET  | `/api/flows` | 列出流 |
| GET  | `/api/export/pcap` | 导出已抓的原始包为 `.pcap`（`?format=pcapng` 出 pcapng；`?capture=<id>` 限定某次抓包），按真实 link type 写盘，可直接 Wireshark 打开 |
| GET  | `/api/stream` | SSE 实时事件流（含 `quic_detected`：识别到 QUIC/HTTP3 握手）|
| GET  | `/api/setup` | 本机抓包环境：CA / 系统代理 / HTTP/3 / Chrome 状态 |
| POST | `/api/setup/prepare` | 一键准备：启动 MITM、装 CA、关 HTTP/3、开系统代理并重启浏览器 `{addr,url,restart_browsers,system_proxy}` |
| POST | `/api/setup/browser` | 打开独立抓包浏览器（`--proxy-server`，不改整机代理）`{addr,url}` |
| POST | `/api/setup/sysproxy/on` · `/off` | 打开/还原系统代理（退出 capx 也会自动还原） |
| POST | `/api/setup/ca/install` · `/uninstall` | 安装/卸载 capx 根证书（当前用户信任库；管理员时同时装系统库） |
| POST | `/api/setup/http3/off` | 关闭 HTTP/3：Windows 写 Chrome/Edge 策略；Linux/macOS 写 Chromium managed policy 与 Firefox `policies.json`。抓包浏览器另有 `--disable-quic` |
| POST | `/api/setup/browsers/restart` | 重启本机 Chrome/Edge（跳过 capx 自己的窗口） |
| GET/POST | `/api/proxy/transparent[/start|/stop]` | 透明 MITM：始终开监听。OS 重定向仅在 `-tags windivert`（Windows）或 `-tags nfqueue`（Linux）时真正拧流量；无后端时带 `redirect_error`。可 `{ports:[80,443,8080]}` |
| GET/POST | `/api/wxhook/capture[/start|/stop]` | 小程序抓流量：有 Frida 则只拧 WeChatAppEx；没有 Frida 则走 WinDivert 本机 TCP 80/443（无需 Proxifier）。证书固定仍要 Frida |
| GET/POST | `/api/wxhook/auto/*` | 小程序 AI 操作：页面快照、截图、点击、输入、滚动、返回、自动遍历和逐动作 HTTP transaction 差分 |
| GET | `/api/mobile/devices` · `/status` | Android 设备列表与代理链路状态；`wired` 核验当前实例 MITM 监听、设备代理和 reverse，不代表解密成功 |
| POST | `/api/mobile/use` | 选择设备 `{serial}`；空 serial 自动选择唯一已授权设备 |
| POST | `/api/mobile/ca?serial=<设备序列号>` | 推送当前 CA 并打开手机安全设置，安装需在手机确认；不修改设备代理 |
| POST | `/api/mobile/capture/start` · `/stop` | `{proxy_port?,install_ca?}`；先启动当前实例 MITM，start 默认使用其监听端口；stop 用 `{}` 恢复当前设备的会话 |
| GET | `/api/mobile/snapshot` · `/screenshot` · `/foreground` | 元素快照（含来源和能力）、PNG 截图、前台包名 |
| POST | `/api/mobile/tap` · `/input` · `/swipe` · `/key` · `/back` · `/launch` | 坐标或元素点击、ASCII 输入、滑动、按键、返回、按包名启动 App |
| GET  | `/api/keylog` · POST `/api/keylog` · GET `/api/keylog/export` | TLS 会话密钥（SSLKEYLOGFILE）：摄入/导出，无需 MITM 即可解密抓到的 TLS（Wireshark 互通）|
| POST | `/api/decode/protobuf` · `/api/decode/grpc` · `/api/decode/packet` · `/api/decode/quic` | 无 schema 解码：protobuf 字段树 / gRPC 帧 / 以太网-IP-TCP 分层树 / QUIC v1 Initial 解密（出 ClientHello SNI·ALPN，已用 RFC 9001 测试向量验证）|
| GET  | `/api/scan/passive` | 被动问题检测：缺失安全头 / 泄露密钥·PII / 宽松 CORS / 反射参数 / 不安全 Cookie |
| GET/POST | `/api/hae` · `/api/hae/rules` · `/api/hae/scan` | 兼容 [gh0stkey/HaE](https://github.com/gh0stkey/HaE)：导入其 `Rules.yml`，按 scope 对请求/响应高亮+提取（复用社区规则集）|
| GET  | `/api/collect` · `/api/collect/wordlist?type=` | 兼容 [gh0stkey/CaA](https://github.com/gh0stkey/CaA)：从抓到的流量提取参数/值/Cookie/路径/文件并按词频排序，导出为 fuzz 字典 |
| GET/POST | `/api/project/export` · `/api/project/import` | 项目存档：scope+规则+会话宏+内联规则+脚本+地址表一键导出/导入 |
| GET/POST | `/api/spoof/arp[/start|/stop]` | ARP 欺骗做局域网 MITM 定位（active，需 `-tags pcap`+管理员）|
| GET  | `/api/hook/agents` · POST · DELETE | 列出/上传自定义 Frida agent；内置 `apimon` 通用函数 Hook（`CAPX_HOOK_TARGETS`）|
| GET  | `/api/policy` | 查看安全策略（active 是否开启、是否启用鉴权）|
| POST | `/api/policy` | 开关 active 主动模式 `{allow_active:bool}` |
| GET  | `/api/audit` | 安全审计记录（主动操作尝试 + 策略变更）|
| GET  | `/api/mem/processes` | 列出运行中进程（PID/名称/用户/命令行），前端下拉选择 |
| POST | `/api/mem/open` | 附加进程 `{pid}` → 返回 session |
| POST | `/api/mem/{sid}/first` | 首扫 `{type,value}` |
| POST | `/api/mem/{sid}/next` | 次扫 `{op,value?}` |
| POST | `/api/mem/{sid}/aob` | AOB 扫描 `{pattern:"48 8B ?? C0"}` |
| GET  | `/api/mem/{sid}/results?max=N` | 命中地址（含 `undo_depth` 显示可撤销层数） |
| POST | `/api/mem/{sid}/undo` | 撤销上一轮扫描（CE 的 Undo last scan） |
| POST | `/api/mem/{sid}/close` | 关闭 session |
| GET  | `/api/mem/{sid}/modules` | 列出目标已加载模块（名称/基址/大小/路径），供 module+offset 与反汇编标注 |
| POST | `/api/mem/{sid}/resolve` | 解析 CE 式地址表达式 `{expr}`：`game.exe+0x1234` / `[[base]+0x10]+8`，返回地址（带 `type` 时一并返回值）|
| POST | `/api/mem/{sid}/patch` | 代码补丁 `{addr,bytes:"90 90"}` 或 `{addr,nop:N}`；`{addr,revert:true}` 一键还原原始字节（active）|
| POST | `/api/mem/{sid}/alloc` | 在目标进程内分配内存 `{size,exec}`（code cave，Windows VirtualAllocEx，active）|
| POST | `/api/mem/{sid}/assemble` | 迷你汇编器 `{at,lines:["jmp 0x...","nop 5","ret"]}` → 字节；`write:true` 直接打补丁（active）|
| POST | `/api/mem/{sid}/ptrfilter` | 指针重扫：只保留仍解析到 `{target}` 的指针路径（目标移动后再筛）|
| GET  | `/api/mem/{sid}/ptrmap` | 导出当前指针路径为可保存的指针图 |
| POST | `/api/mem/{sid}/ptrmap/check` | 用 `{paths,target}` 校验导入的指针图，返回仍命中 target 的路径（跨运行复用）|
| GET  | `/api/mem/addrlist?sid=` | 地址列表（含冻结状态 `frozen`/`freeze_mode`，及表达式项的 `resolved` 实时地址） |
| POST | `/api/mem/addrlist/{id}/freeze` | 一键冻结地址列表条目 `{sid,value?,mode?}` |
| POST | `/api/mem/addrlist/{id}/unfreeze` | 解冻地址列表条目 `{sid}` |
| GET  | `/api/hook/status` | Hook 引擎状态（`frida`/`stub`）+ 活动会话 |
| GET  | `/api/hook/procs` | 列出可注入进程（无需 frida，走 tasklist/`/proc`） |
| POST | `/api/hook/attach` | 注入并 Hook `{pid,agent}`（agent 默认 `tls`） |
| POST | `/api/hook/detach` | 结束会话 `{session}` |
| GET  | `/api/hook/sessions` | 列出活动 Hook 会话 |
| GET  | `/api/hook/events` | TLS 明文等 Hook 事件（加密前/解密后） |
| GET  | `/api/rules` | 列出代理层 Match&Replace 规则 |
| POST | `/api/rules` | 新增规则 `{target,where,header?,match,replace,action}` |
| DELETE | `/api/rules/{id}` | 删除规则 |
| GET  | `/api/inline/status` | 原始包改包后端状态（`windivert`/`stub`）+ 运行态 |
| POST | `/api/inline/start` | 启动原始包改包 `{filter}`（需 WinDivert + 管理员） |
| POST | `/api/inline/stop` | 停止 |
| POST | `/api/inline/send` | 注入原始包 `{packet:"<hex>",outbound}` |
| GET/POST | `/api/inline/rules` | 原始包规则列表 / 新增 `{proto,port,match,replace,action}` |
| DELETE | `/api/inline/rules/{id}` | 删除原始包规则 |
| GET  | `/api/dnslog/status` | DNSLog 对接状态 + 平台连通性自检 |
| POST | `/api/dnslog/config` | 配置平台 `{base_url,api_key}`（持久化到 `~/.capx/dnslog.json`）|
| GET  | `/api/dnslog/payloads` | 列出已申请的 OOB 子域名及命中状态 |
| POST | `/api/dnslog/payloads` | 申请新子域名 `{domain?,note?}` |
| DELETE | `/api/dnslog/payloads/{subdomain}` | 停止本地追踪某 payload |
| GET  | `/api/dnslog/check` | 检测子域名是否收到外连 `?subdomain=&protocol=&since=&limit=` |
| POST | `/api/dnslog/poll` | 立即轮询全部已追踪 payload |

### Android App 抓包与操作

另有「隔离微信测试」入口：完整官方微信运行于 Windows Sandbox，默认使用项目运行目录自带的官方安装包（`runtime/wechat/WeChatSetup.exe`），宿主无需安装微信。也支持导入其他腾讯签名安装包，兼容本机程序文件来源；`POST /api/wxdesk/prepare` 使用 `{source:"bundled"}`、`{source:"installer",installer:"EXE路径"}` 或 `{source:"client",wechat_exe:"程序路径"}`。主机页面通过专用文件通道读取画面、点击、Unicode 输入及滚动。未连接沙箱时不会回退操作本机主号；新 MCP 工具为 `capx_wxdesk_*`。关闭沙箱会清除微信账号环境，首次及后续登录按官方客户端要求确认。需要启用 Windows Sandbox，真实沙箱运行与具体小程序兼容性仍需验证。使用和构建边界见 [隔离微信测试说明](../capx-desktop/build/isolated-wechat/README.md)。

AI 可通过 `capx-mcp` 调用 `capx_wxauto_*` 与 `capx_mobile_*` 工具。截图以 MCP 图片返回；小程序快照可带 `screenshot:true` 同时读取元素和图片。手机工具的 `serial` 在 GET 与 POST 请求中均传入目标设备。已有自动遍历按规则运行，自然语言任务由连接的 AI 客户端决策；扫码登录联动及内置 AI 任务面板仍需实现。详见 [AI 自动化连接说明](../capx-desktop/build/app-capture/AI-AUTOMATION.md)。

手机 Wi-Fi 手动代理使用电脑同一网络的局域网 IP。App 抓包页的「Wi-Fi 手机代理」可列出电脑网卡并单独开启该 IP 的代理入口，Android 与 iPhone 均可连接；它与当前 Capx 的证书、上游代理和历史共享，不更改电脑系统代理。REST 为 `GET /api/proxy/lan`、`POST /api/proxy/lan/start {"host":"电脑局域网IP","port":18090}` 与 `POST /api/proxy/lan/stop`。电脑防火墙须允许所选 TCP 端口；iPhone 还须安装并信任当前 CA。Android USB 模式仍使用 `adb reverse`，该模式中的 `127.0.0.1` 会转发到电脑。

DNSLog 默认平台为 `https://dns.baishax.xyz`，通过 `X-API-Key` 鉴权。`POST /api/dnslog/config` 可传 `base_url`、`api_key`、`set_default:true` 设置当前用户所有新实例的默认配置；实例各自保留 payload 历史。默认配置位于 `~/.capx/dnslog-defaults.json`（可由 `CAPX_DNSLOG_DEFAULTS_FILE` 指定），Windows 使用当前用户 DPAPI 加密密钥，源码和状态接口不含完整密钥。相同平台地址不填密钥会保留已有密钥。`GET /api/dnslog/logs?page=1&page_size=20&subdomain=...` 和 MCP `capx_dnslog_logs` 分页读取日志，不生成或重置平台 API Key。已有显式实例配置仍可覆盖默认。

Web 控制台和桌面端均提供「App 抓包」入口（位于「客户端抓包」旁），支持设备选择、开始/停止、CA 推送、启动 App、截图点击、滑动、输入和元素读取。选择设备后，点击「推送 CA 证书」并在手机确认安装，再点击「开始抓包」；本地 MITM 未启动时会自动启动。操作手机后，点击「查看 HTTP 流量」进入当前工作区的请求历史。停止仅恢复该手机的抓包配置，不停止其他功能共享的 MITM 监听。

手机需开启 USB 调试并授权，主机通过 `ADB_PATH` 或 PATH 查找 adb。所有设备操作接口都支持 `?serial=<设备序列号>`，请求绑定设备而不改写全局选择；未指定时沿用 `/api/mobile/use` 的默认选择。页面不依赖 mobile-mcp/Appium。`start` 保存设备原来的全局代理，`stop` 或守护进程正常退出时恢复；只移除本实例创建的 reverse，其他工具后续改写的配置会保留。设备断开时恢复会报错并保留会话供重试；进程被强制终止时，内存中的恢复记录会丢失。

`install_ca:true` 将 CA 推送到 `/sdcard/Download/capx-ca.crt` 并尝试打开安全设置，安装仍需在手机上确认。是否能取得 HTTPS 明文取决于目标 App 是否使用代理、信任证书及其证书固定策略；仅安装用户 CA 不保证 App 信任，见 [Android 网络安全配置](https://developer.android.com/privacy-and-security/security-config)。`wired:true` 只表示代理链路配置与本实例监听匹配。

快照保留 `elements`，新增 `source`、`degraded`、`supports_text`、`bounds_accurate` 和 `note`。uiautomator 不可用时回退到 dumpsys；回退不提供文字或描述，也不能还原 WebView DOM、滚动偏移、视图变换和窗口屏幕偏移，点击前需结合截图核对。`tap` 支持 `{x,y}` 或 `{text,resource_id,content_desc,partial}`，完整 resource_id 精确匹配，也接受短 entry name。`input` 使用 `{value}`，原生 adb 只支持可打印 ASCII；手机输入法应切到英文模式，中文模式可能只产生候选词而不准确上屏，中文输入需输入法或 Appium 后端。`swipe` 使用 `{x1,y1,x2,y2,duration_ms}`，`key` 使用 `{keycode}`，`launch` 使用 `{package}`。

### M5：Frida 进程注入 + TLS 明文提取（绕过证书固定）

Hook 层在**加密前/解密后**拿到明文——即使目标开了证书固定（cert pinning）也照样可读。
内置 `tls` agent 覆盖主流原生 TLS 栈：

- **OpenSSL / BoringSSL**：`SSL_write`/`SSL_read`（含 3.x 的 `*_ex` 变体），并通过 `SSL_get_fd`→`Socket.peerAddress`
  回传对端 `ip:port`，让明文能与 L3/L4 流、HTTP 事务**关联到同一条会话时间线**。
- **NSS（Firefox/Thunderbird）**：`PR_Write`/`PR_Read`
- **GnuTLS**：`gnutls_record_send`/`gnutls_record_recv`
- **Windows SChannel（.NET/WinHTTP/原生程序）**：`EncryptMessage`/`DecryptMessage`

另有内置 `java` agent（`Java/Android`，Conscrypt/OkHttp）。明文不再被截断到 2KB（提到 64KB，可容纳完整请求/响应体）。
进程枚举不依赖 frida（用 `tasklist`/`/proc`）。注入优先用发行包自带的 `runtime/frida/frida.exe`（`build-windows.ps1` 会下载锁定版本），也可用 `CAPX_FRIDA` 指定 CLI。没有 CLI 时才回退 `pip install frida` + 系统 Python。缺失时 attach 返回 501，抓流量不受影响。

```powershell
# 可选：没有发行包 runtime/frida 时
pip install frida
dist\captured.exe -addr 127.0.0.1:19091 -allow-active
# 列进程 → 注入 → 看明文（带上启动时打印的 token）：
curl http://127.0.0.1:19091/api/hook/procs -H "X-Capx-Token: <token>"
curl -X POST http://127.0.0.1:19091/api/hook/attach -H "X-Capx-Token: <token>" -d "{\"pid\":1234,\"agent\":\"tls\"}"
curl -X POST http://127.0.0.1:19091/api/hook/attach -H "X-Capx-Token: <token>" -d "{\"spawn\":\"C:/path/app.exe\",\"args\":[],\"agent\":\"tls\"}"
curl http://127.0.0.1:19091/api/hook/events -H "X-Capx-Token: <token>"
```

解释器可用 `CAPX_PYTHON` 覆盖；便携 CLI 用 `CAPX_FRIDA`。注入需要对目标进程的调试权限。

### 透明拦截 + TLS keylog（抓不到/解不开的根治）

普通代理只能拦"会读系统代理"的客户端。**透明/内联拦截**（`/api/proxy/transparent/start`）配合 OS 把
:80/:443 重定向到该监听口（WinDivert/NFQUEUE/iptables），就能 MITM 无视代理的 App：嗅探首字节区分 TLS/HTTP，
按 **SNI**（TLS）或 **Host 头**（明文）取上游，复用与显式 CONNECT 相同的解密管线。

**TLS keylog** 提供"无需当代理也能解密"的另一条路：① `POST /api/keylog` 摄入客户端 `SSLKEYLOGFILE`；
② Frida `tls` agent 通过 `SSL_CTX_set_keylog_callback` 把 master secret 导出（证书固定下也行）；
`GET /api/keylog/export` 出标准 keylog，capx 自抓的 TLS 流与 Wireshark 都能解。

### Lua 改包 / 自定义 Hook / 被动扫描

- **Lua 改请求/响应**：脚本里 `capx.on_request(fn)` / `capx.on_response(fn)`，`fn` 返回 `{headers=,body=}` 即可改写实时流量（mitmproxy 式，不止正则规则）。
- **自定义 Frida agent**：`POST /api/hook/agents {name,script}` 上传任意 JS agent；内置 `apimon` 通用 agent 可 hook 任意导出函数并打印参数/返回（`CAPX_HOOK_TARGETS=connect,send,...`）。
- **被动扫描**：`GET /api/scan/passive` 对已抓 HTTP 历史做无侵入检测（安全头/密钥/PII/CORS/反射/Cookie）。
- **HaE 规则引擎**：兼容 [gh0stkey/HaE](https://github.com/gh0stkey/HaE) 的 `Rules.yml`，`POST /api/hae/rules` 导入后 `GET /api/hae/scan` 按 scope（请求/响应的行/头/体）做高亮+提取，支持 `f_regex`/`s_regex` 二次提取与 `{0}` 分组格式化。Go 用 RE2，少数依赖回溯/前后断言的 HaE 规则无法编译会被跳过并列出。控制台「增强」标签页可直接粘贴导入。
- **协议解码**：protobuf/gRPC 字段树、以太网分层解码树；HTTP 历史支持 Wireshark 式显示过滤 `?filter=status>=400 and host contains api`。
- **QUIC/HTTP3**：sniffer 识别 QUIC 握手并**解密 v1 Initial 包**（密钥由 DCID 派生，无需任何 secret），抽出 ClientHello 的 SNI/ALPN。**Handshake 与 1-RTT 包也已支持解密**：从 capx 的 keylog（`SSLKEYLOGFILE` 摄入或 Frida 导出的 TLS secrets）派生 QUIC 包保护密钥，覆盖 AES-128-GCM / AES-256-GCM / ChaCha20-Poly1305 三套件与 AES/ChaCha 两种头保护，自动重建包号（可选 `largest_pn` 提示）并解析全部 RFC 9000 帧型（STREAM/CRYPTO/…）。`POST /api/decode/quic` 可传 `{hex,dcid_len,largest_pn,keylog,client_random}`；已用 RFC 9001 官方测试向量（A.2 Initial、A.5 ChaCha20 1-RTT）验证。
- **控制台「增强」标签页**：透明拦截开关、keylog 摄入/导出、解码器、被动扫描、项目存档导入导出、ARP 欺骗，均已接 UI。
- **agent 客户端**：新增 keylog/passive-scan/decode/transparent/project/ARP/自定义 agent 等方法。

### M6：Match&Replace 改包

两层改包能力：

1. **代理层（默认，纯 Go，已解密 HTTP/S）** —— `/api/rules`。对**请求/响应**的
   `body`/`header`/`url` 做正则匹配，`replace`（支持 `$1` 分组）或 `block`（请求→403）；
   改 body 后自动修正 `Content-Length`。每条规则有命中计数。

```powershell
dist\captured.exe -addr 127.0.0.1:19091 -proxy 127.0.0.1:18080
# 把响应体里的 "Example Domain" 改成 "CAPX-PWNED"（明文 HTTP 与解密后的 HTTPS 都生效）
curl -X POST http://127.0.0.1:19091/api/rules -d "{\"target\":\"response\",\"where\":\"body\",\"match\":\"Example Domain\",\"replace\":\"CAPX-PWNED\"}"
curl -x http://127.0.0.1:18080 http://example.com/
```

3. **条件改包（MaR 风格）**：代理层规则支持「条件门控」——仅当 `cond_where`（url/header/body/status/any）上 `cond_match`（可正则 `cond_regex`、可取反 `cond_negate`）满足时才执行 replace/block，对标 [gh0stkey/MaR](https://github.com/gh0stkey/MaR) 的精确匹配-智能替换。

2. **原始包层（Windows `-tags windivert` 需管理员 + WinDivert 驱动；Linux `-tags nfqueue` 需 root）** —— `/api/inline/*`。
   Linux NFQUEUE 后端会**自动管理 iptables 规则**：`start` 时按 `filter`（如 `tcp`、`udp`、`port 443`、`tcp port 8080`）
   向 OUTPUT/INPUT（含 ip6tables）插入 NFQUEUE 目标规则，`stop` 时自动删除，无需再手动配置 iptables（缺 iptables 时优雅降级，假定调用方已自备规则）。
   在网络层拦截/改写/丢弃任意 TCP/UDP 包：AOB 十六进制匹配（支持 `??` 通配），
   `replace`（默认等长；置 `allow_resize:true` 可变长——引擎会重排包并修正 IPv4/IPv6 与 UDP 长度字段）
   或 `drop`，可按 `proto`/`port` 过滤；改后由 WinDivert 重算校验和。**TCP 变长改写现已有状态跟踪**：
   引擎按连接四元组维护每方向累计字节增量，自动改写后续报文的 SEQ、把反向 ACK 从改写后序号空间映射回原始空间，
   并重算 TCP 校验和，使变长改写不再打乱 TCP 流（在序到达、含重传幂等下正确；SACK 选项内偏移与激进乱序为已知限制）。
   IPv6 解析会正确跳过扩展头链定位 TCP/UDP。还能 `send` 注入原始包。缺驱动时优雅降级（`start`/`send` 返回 501，规则引擎仍可用）。

```powershell
go build -tags "pcap memscan_ffi windivert" -o dist\captured.exe .\cmd\captured
# 丢弃发往 53 端口、负载含 ffff 的 UDP 包：
curl -X POST http://127.0.0.1:19091/api/inline/rules -d "{\"proto\":\"udp\",\"port\":53,\"match\":\"ff ff\",\"action\":\"drop\"}"
curl -X POST http://127.0.0.1:19091/api/inline/start -d "{\"filter\":\"udp\"}"
```

### DNSLog 带外（OOB）检测

对接 [DNSLog 平台](https://github.com/hquip/dnslog)，做 Collaborator 式的无回显（盲打）
漏洞检测：SSRF / XXE / JNDI / 盲注等。流程是「申请唯一子域名 → 塞进目标请求触发
外连 → 轮询是否收到 DNS/HTTP 回连」。捕获到命中后会推送 `dnslog_hit` 事件到 SSE 流
与控制台「日志」面板；后台每 15s 自动轮询尚未命中的 payload。控制台「DNSLog」标签页
提供配置、一键生成 payload、命中列表。配置（含 API Key）与已申请的子域名持久化到
`~/.capx/dnslog.json`。

```bash
# 1) 配置平台地址 + API Key（X-API-Key，DNSLog 控制台「个人中心」生成）
curl -X POST http://127.0.0.1:19091/api/dnslog/config \
  -d '{"base_url":"https://dnslog.example.com","api_key":"<api_key>"}'
# 2) 申请一个唯一子域名（full_domain 即可用作 SSRF/XXE 的回连地址）
curl -X POST http://127.0.0.1:19091/api/dnslog/payloads -d '{"note":"login ssrf"}'
# 3) 把 full_domain 塞进目标请求触发后，轮询是否命中
curl http://127.0.0.1:19091/api/dnslog/check?subdomain=<sub>
```

## 安全与合规

内存读写、内联改包、注入、ARP/DNS 欺骗均需管理员/调试权限，**仅可用于你拥有授权的目标**。

capx 的本地 API 默认开启以下硬化（这些都是真正落地、有单测覆盖的，不再只是文档承诺）：

- **本地 token 鉴权**：启动时生成随机 token 并持久化到 `~/.capx/token`（0600），日志里也会打印。所有 `/api/*` 调用需带
  `Authorization: Bearer <token>`、`X-Capx-Token: <token>` 或同源 cookie（内置控制台自动通过 `SameSite=Strict` cookie 携带，无需手动配置）。
  可用 `CAPX_TOKEN` 指定、`CAPX_AUTH=0` 关闭（仅限可信单机）。agent 客户端会自动从 `CAPX_TOKEN`/`~/.capx/token` 读取并附带。
- **反 DNS-rebinding / 反 CSRF**：拒绝 Host 头为域名（仅放行 `127.0.0.1`/`localhost`/IP 字面量）的请求，并校验浏览器 `Origin` 必须是本机同源。
- **被动默认 + active 闸门**：默认被动只读；**注入/改包/进程 Hook/内存写/加载脚本**这类主动原语需显式开启
  （`POST /api/policy {"allow_active":true}` 或启动加 `-allow-active`）。每次主动操作都会写入审计环，可经 `GET /api/audit` 查看；所有写操作有限速。
- **脚本沙箱**：Lua 插件运行在去掉 `os`/`io`/`load`/`require` 的沙箱里，且单次回调/加载有 500ms 执行超时，无法执行命令或拖死引擎。

可选 `-state-dir <dir>` 把抓包状态（flows / HTTP·WS 历史 / hook 事件 / mem 命中 / 事件）持久化，跨重启恢复。
