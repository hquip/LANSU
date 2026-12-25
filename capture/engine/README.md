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

capx 是独立 Go 模块（`github.com/hquip/capx`），所有命令在 `packet-capture/capx/` 目录下执行。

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
Windows 发布包内置小程序运行时：`scripts/build-windows.ps1 -WmpfRuntime <WeChatWin_*.exe | install.7z | RadiumWMPF.bin | RadiumWMPF 目录>` 会把官方 RadiumWMPF（`host\wmpf_host_export_x64.dll` + `runtime\`，约 440 MB）解包到 `dist\RadiumWMPF`，校验腾讯签名并写 `dist\RadiumWMPF.manifest.json`（SHA-256）；运行时只进发布包，不进 git。随包运行时优先于已安装的微信，但 `CAPX_WMPF_ROOT`/`CAPX_WMPF_RUNTIME` 显式指定的运行时始终最优先；旧的独立启动接口（`/api/wxhost/launch`）只会选带外层 `WeChatAppEx.exe` 的运行时。打包时强制 `windows/amd64`，解包、验签和哈希都在临时目录完成，通过后才替换 `dist` 里的旧包；`capx-wxshim.exe -mode host [-login -app-id wx...]` 只用导出的 `GetBrowsingService` + `QueryInterface`，不依赖版本偏移。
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

另有「自研小程序宿主」入口：不启动微信客户端、不使用 Windows Sandbox，capx 直接把 WMPF 运行时（`WeChatAppEx.exe` + `runtime\flue.dll`）拉起来当作自己的小程序宿主。运行时从已安装的微信插件目录（`%APPDATA%\Tencent\xwechat\xplugin\plugins\RadiumWMPF`）复制到任意位置即可，例如 `D:\wmpf_portable`，也可用 `CAPX_WMPF_ROOT` 指定根目录；`GET /api/wxdesk/environment` 会报告运行时是否自洽（`self_contained`）、`FlueMain` 导出是否命中、每个二进制是否只依赖系统 DLL。宿主用 `--mojo-platform-channel-handle` 起 mojo 父端，进入 `browser_init`（network + gpu 子进程），实例数据目录按 `--wmpf_root_dir` 隔离，停止时跟随 job 对象回收整棵进程树。登录态来自本地 `cloud_account.txt` 的永久 cloud session（`GET /api/ilink/status`、`POST /api/ilink/reuse`），`ilink_wrapper.dll` 在无微信客户端进程里可直接取到 context。小程序渲染进程还没能在自研宿主里起来，原因已经测量清楚，不是门禁问题。自研浏览器确实自己拉起子进程：`CreateProcessW` 被 hook 到，emit 被接受后它立刻用完整开关表启动 `--type=utility --utility-sub-type=flue.mojom.ILinkServiceHost`（`--product-id=1002 --wmpf_root_dir=… --instance-index=0 --flue-runtime-dir=… --mojo-platform-channel-handle=N /prefetch:14`），对照组跳过 emit 就完全不出现第二个 utility，所以请求真的被处理了；这些子进程也都加载了 `ilink_wrapper.dll` 与 `ilink2.dll`。但整棵树没有任何 established TCP 连接，utility 里的 `connect`/`WSAConnect`/`getaddrinfo` 在 12 秒窗口内零命中，`IlinkContextNoPB::Config` 与 `GetCloudSession` 一旦调用就永久不返回。把 `--wmpf_root_dir` 换成 junction 到真实 `radium` 树的目录（`ilink\<hash>\wechat\cloud_account.txt` 的永久 session、`psk.key`、`host`、`kvcomm`、`netbridge`、`tdi` 全都可见）与空目录产出完全一致，说明 utility 不会自己从 profile 目录里取会话——官方装机里唯一把 session 推给它的组件是 `Weixin.exe`，走的是 mojo 父端通道。这才是这条路的硬边界：自研浏览器能启动并寻址每个子进程，但树里没有任何东西能给 utility 递进 iLink 会话。但会话这一半已经能补上：`std::shared_ptr` 的对象在 `+0`、控制块在 `+8`，此前把 `+8` 当 `this` 才会永久阻塞；按「`IlinkContextNoPB::Init`（65 字节 `StartConfig`）→ `Config` 回读 → `CloudSessionNoPB::Config`（`kTdiKeyCloudSession` 解出的 37 字节）→ `LockToUseCustomAuth`（返回 36 字节 custom auth key）」的顺序灌进去，utility 侧是能配置成功的。另一半是线程序列归属：`shim+0x386740` 回答「这个线程是否拥有该上下文的序列」，launcher 经 `shim+0x377740 → 0x36C780` 问到它；答否时走回退分支，而回退分支最后经上下文 vtable slot 0 调用 `shim+0x222C20`（0x1E8 字节删除析构器）把启动上下文销毁，`LaunchAppletStandalone` 于是永不返回。把该谓词强制为 1（`-own-sequence`）后，同一个调用会返回，`flue+0xDC62DE8` 的 iLink 容器也从 null 变成有效指针。

缺口已经收窄到一句话：自研浏览器从头到尾没有请求过渲染进程。判据是子进程启动器 `flue+0x2633e90` —— 它是 `--wmpf-render-type=` 与 `--utility-sub-type=` 唯一的格式化者，也就是 `BrowserChildProcessHost` 的启动入口。在一次完整运行里它只被进入两次，第四参数（存进 `ebp`）分别是 5 和 6，两次都返回 0，而这两次对应的就是 network service 与 `ILinkServiceHost` utility；整轮 `CreateProcessW` 里没有任何一条命令行带 `--wmpf-render-type=`。作为对照，在官方浏览器（三个 renderer 都在世时）同一窗口内该函数进入次数为 0 —— 它的 renderer 是更早创建的，这个函数已不在那条路径上。`flue+0x28a3620`（启动器用 `ebp` 调它）对 0..15 全部返回 -1，所以它不是类型映射表：启动器是靠把类型串与字面量 `"renderer"`（`0x263410e`/`0x2634130`）比较来分类的。所以不是「renderer 起来失败」，而是它从未被请求。请求方是 applet host，而 applet host 只活在 `Weixin.exe` 里：实读客户端（pid 16020）得 `manager+0x18` 即 host、`host+0x28` 是 0x1F8 的 remote、`host+0x48` 是它的包装对象、`host+0x30` 为 0；官方浏览器（pid 22940）根本没加载 `wmpf_host_export_x64.dll`。shim 是客户端里的 mojo 父端，浏览器只是它驱动的 renderer 宿主。

此前两条读数已被实测推翻，不要再当判据：加密门的返回值 `rv=0x1c` 不是判决 —— `flue+0x264e0e0` 只有一个 `ret`（`0x264e47c`），紧跟在 `call 0x3d43580`（`operator delete`）之后，而唯一承载语义的 `[rsp+0x68]` 只在「no login status, dropped」分支写 0、在 `0x264e42d` 写 0xff，所以 `rax` 到 `ret` 时是释放函数留下的垃圾；门禁本身是 fire-and-forget：把 request move 进 sink、经容器 vtable slot 2 派发 method 0x65、再拆 request。而那次派发打到的是**真实** ILinkService 实例而不是快速失败桩：在派发点读容器得 vtable `flue+0xbe87400`、slot 2 解析到 `flue+0x2c6a730`，容器 `+8` 与 `+0x28` 都非空（`+0x18` 是 `0x1badbad00` 哨兵，表示未启用）。请求确实发出去了。

把 shim 搬进自研浏览器直接做工，会停在一次等待而不是崩溃。`0x24c560` 取上下文时经过 `0x1d44a0`，它走调用线程的 TLS：索引 `[shim+0x5ad0a0]`、块 `gs:[0x58][索引]`，要求 `块+0x168` 是非空指针且其目标非空，否则 `int3`，而重复触发的异常风暴最终表现为栈溢出。这个槽是可以在调用线程里种出来的 —— 用 `mov rax, gs:[0x30]; ret` 蹦床读 TEB（这里用 `NtQueryInformationThread` 的 `ThreadBasicInformation` 无论缓冲多大都返回 `0xC0000004`），块不存在就分配，再写入上下文对象 —— 种完确实改变了结果：异常风暴消失。但接下来 `0x24c560` 进入后永不返回，且没有访问违例、没有 `ExitProcess`、没有 `TerminateProcess`、没有 `RaiseException`，即它是在等而不是在崩。不是 shim embedder 的浏览器没有东西可以满足这个等待。

另外两个曾经被当成缺陷的现象已排除：iLink utility 的通道 I/O 全零（`NtReadFile`/`NtWriteFile`/`NtDeviceIoControlFile`/`NtRemoveIoCompletion`）在官方装机上同样全零（按命令行认出的官方 `ILinkServiceHost` 与 network service 都是 0），所以这不是自研宿主的差异；`browser 不读平台通道` 也一样，官方 browser 同样 `reads=0`。产品目录那条早期判断也作废：自研宿主里那条 `{}\runtime\WeChatAppEx.exe` 的 `CreateProcessW` 之所以失败是因为第 8 参 `lpCurrentDirectory` 也是 `{}\runtime`（返回 `267 = ERROR_DIRECTORY`），把命令行与当前目录一起改写后 `SPAWNFAIL` 完全消失、六个 `--product-id=1000` 子进程真正起来，而 renderer 依然不被请求 —— 说明它与渲染进程无关。加密门禁（`POST /api/wxhook/gate/enable`）仍然必要：不放行时 emit 会被当场拒掉，放行后才有上面那条 utility 链路。渲染进程一旦起来，`capx_wxdesk_screenshot/tap/input/key/scroll` 会全部走 CDP 域（`Page.captureScreenshot`、`Input.*`），不是系统级 SendInput。MCP 工具为 `capx_wxdesk_*`；`CAPX_MCP_SELF_HOSTED=1` 只暴露这组工具与该模式说明。运行时版本升级会更换 `flue.dll`，门禁用字节模式定位而非固定偏移，`GET /api/wxhook/gate/status` 可复核。

自建宿主的边界也做成了可查的：`GET /api/wxhost/shim` 会静态分析 `wmpf_host_export_x64.dll`（真正持有 applet 管理器与进程拉起逻辑的模块），列出 `LaunchProcessAndApplet`、`LaunchAppletStandalone`、`IAppletManagerV3` 等入口所属的函数区间，并从 `LaunchAppletStandalone` 的反汇编里解出它的前置校验——`remote_offsets` 给出必须非空的对象字段（实测 `0x28`/`0x30`），`dereferences_fourth_arg` 说明第四个参数被按「可移动的 remote」消费。校验不通过时它打印 `fail. remote is invalid.` 并直接返回，而这个 remote 只能由真正的 mojo 父端在创建 browser 时注入，所以裸进程无法凭自身满足——这就是「完全不要 mojo 父端」的硬边界。`GET /api/wxhost/shim-probe` 只读地加载 shim 并报 `GetBrowsingService` 的 vtable 与 `+0x18` 上的 applet host，不会调用任何 init 槽。想实际试一次这些入口，用 `GET /api/wxhost/shim-run?mode=dump|init-browsing|init-applet|launch-standalone`：调用会让宿主进程崩溃，所以每次都在一次性子进程里跑，接口回的是退出码加上 shim 自己打印的日志，daemon 不受影响。找不到子进程时把 `capx-wxshim.exe` 放到 daemon 同目录，或用 `CAPX_WXSHIM_BIN` 指定。

缺口的最终形态不是「哪条消息没发」，而是**协议的另一半没人实现**。把门禁在浏览器自己的模块副本里放行之后，整条链一路走到浏览器主动开口：launch 命令（消息 id `0x4AB78011`）被构造、被派发、进入 `ILinkService::LaunchApplet`，浏览器随后把帧写回父端——一次运行里是 5184、128、112 三个字节数，三帧的 `WriteFile` 全部返回 `0x0`。这 112 字节落在 shim 在我们进程里创建的那条 `mojo.<宿主pid>.<实例>.<随机>` 通道上，然后就没有然后了：10ms 采样它的 `FILE_PIPE_LOCAL_INFORMATION`，`ReadDataAvailable` 从 launch 之后 18ms 起恒为 112，直到浏览器退出都没变过；同一时刻全族其它管道一律 `readAvail=0`。父端不是慢，是没人读——shim 的 `ReadFile` IAT 槽整轮 `hits=0`，整个模块只有六处 `ReadFile` 引用，其中唯一可能服务这条管道的是 `shim+0x124190` 那个读循环，而装载它的 `shim+0x123610` 是 vtable `shim+0x4E4098` 的 slot 11：镜像里没有 `lea`、没有绝对指针、没有静态调用者，只有运行期写入者才装得上，而这个写入者在我们的进程里从不发生（用实机基址扫内存，那个任务对象在任何时刻都不存在）。所以「读写对称」这件事在 shim 里根本不存在，它是给真 embedder 预留的半个协议。

这 112 字节**不能**被当成 applet 启动请求来读——这一点是拿数据打掉的，不是推断。把门禁放行后录下浏览器全部 ≥64 字节的管道写（65 条）并按声明字段分类，结果是：64、80、88、112、128、192、200、312 字节的每一帧，`0x10` 都是 `0x0018`（24 字节块长）后跟一个在 1/3/20/22/33 之间自由走动的计数，`0x18` 是每条通道自增的序号，`0x28`/`0x30` 是两个自由变化的小计数。官方客户端自己那段 112 字节邀请在这些字段上与这台浏览器的普通 64 字节消息**逐字段相同**。所以帧长和任何头字段都无法把「邀请」与「普通接口调用」分开，此前「112 字节 = 请求」是长度巧合得出的错误结论；想从字节形状反推协议，就是这几轮反复踩的同一个坑。

`capx/internal/wxshim/parent.go` 与 `parent_windows.go` 就是补上的那一半，而且两个方向都有：读的一侧 `ParentReader` 按每帧自己声明的长度从字节流里切帧（对端会把长报告、短帧、112 字节帧连着写，字节模式管道会合并，把一次读当成一帧就会丢掉后面的帧并把长度不符报成协议拒收），`ParseParentFrame` 校验头部两个长度字段并解出名字哈希、payload 头与 `ParentBody` 里那四个只用于互相比对的字段（`BodyNote` 把「这些字段分不出帧的种类」连同实测数字一起钉在代码里，免得下一轮再试一次形状分类），`ParentPump` 是同步单线程循环（对端关闭属于正常收尾，返回 `nil` 而不是错误——把浏览器十秒空闲退出报成失败，会让真正的故障淹没在每轮的假失败里），`ReadParentFrame` 是单帧便捷入口；写的一侧 `WriteParentFrame` 负责父端方向，写前同样校验两个长度字段，因为接收方对长度不符的帧是静默丢弃（`WriteFile` 照样成功），截断的应答和拒收的应答在外部完全同形。

只有读没有写不是对端：通道开头的交换需要应答，否则浏览器会把挂起的读永远留在没人确认的请求上，这正是 112 字节停在 `ReadDataAvailable=112` 到进程结束的样子。所以 `-mode parent-read` 加了 `-reply <hex>`（收到第一帧后逐字节回写一个帧）与 `-echo`（用收到的那帧原样回），两者都在 `capx-wxshim` 里、不需要 shim、不受门禁影响；`-pipe <名字>` 作为客户端接上已存在的通道，加 `-own` 则由自己创建并等客户端连上，`-seconds` 控制读取窗口，帧逐条打到 stderr（`frame N frame total=… name=0x… name_word=0x… seq_word=… size=… flags=… bytes=… w10=… seq=… a28=… a30=… head=…`），JSON 报告里带 `frames` 与 `replied`。两处自检跑过真实管道：一次写入 168 字节的两帧被切成 `total=112 name=0x000000004ab78011` 与 `total=56 name=0x1122334455667788` 两条（合并写、拆分读、超大声明拒绝三种情形），以及回写往返——写进去的 32 字节 `100000002000000088776655443322110800000001000000aaaaaaaaaaaaaaaa` 在客户端原样读回，`identical=True`。

不过回写一个抓来的帧只能让握手多走一步，不能让它走完。抓来的 112 字节帧里带着重复句柄值，而句柄值只在持有它的进程里有效；浏览器收到这些字节会去接纳它从未拿到的句柄，于是握手比「完全不应答」只多推进一步就停住。这就是 `parent.go` 里 `ParentMintNote` 记下的结论，也是为什么下一步不是继续完善应答表：要让邀请在本进程里铸出来。

这个结论后来被一次对照实验钉死，不再是推断。如果浏览器静默是因为父端「应答得太少」，那么对每一帧都应答就应当换来更多入站帧；实测（`ANSWERALL=1`，即对每个 ≥24 字节的入站帧都回写一次邀请）与「只答第一帧」的结果完全相同：`[<-] t=0.40s 80 bytes …` / `[->] t=0.40s invitation 112/112 ok=1 err=0`，此后 `inbound frames after the answer: none`，连 `read failed` 都没有——通道没断，只是浏览器不再说话。所以抓来的应答是被**拒绝**了，而不是到得太晚。`ParentMintNote` 与 `TestParentMintNoteRecordsTheAnswerAllMeasurement` 一起把这条实验留在仓库里。

再往上那层才是真正的缺口：读完只是拿到字节，而这条通道上跑的是 mojo node 的握手（接受邀请、把随帧带来的句柄收下、回自己的应答），不是「请求/响应」消息。也就是说父端要复刻的是一个 node，而不是一个 applet host 入口——先有 node，applet 接口通信才有意义，`WebContents` 与 renderer 是那之后的事。

帧头后来被重新拆过一次，因为把偏移 8 当「64 位消息名」解释不通。实测是五个 dword：偏移 8 是消息名、偏移 0xc 是这条通道自己的序号。连续十帧的序号从 14 走到 24，而共享通道上抓到的每一帧都停在 13——它是阶段标记而不是计数器；消息名在协议流量上确实是名字（launch 命令自己的帧在偏移 8 上是 `0x4ab78011`），在控制流量上却是每次运行都换的值（三轮同配方分别读到 `0x194a4810`、`0x2cbc812d`、`0x600ee32c`，三个值在 shim/flue/ilink2/可执行体里全部零命中），所以它只能记日志、不能拿来路由。`parentframes.go` 的 `ParentFrame` 因此拆出 `Name` 与 `Seq` 两个字段，`wxshim` 的那份再拆出 `NameWord`/`SeqWord`。

同一轮还测到一件与上面「应答被拒绝」不冲突、但顺序更重要的事实：**父端本来就在漏读**。在 `mgrwebview` 一次都没触发（只有 manager launch）的那一轮里，从共享通道的 server 端仍然读到了一个 128 字节帧——浏览器不等谁来催就会往上写。这个读数是间歇的：三次完全相同的运行分别得到「一帧」「零帧」「零帧」，所以单轮拿不到帧不能当作「没发」。合起来的结论是：先要有稳定的读者把每一帧都收下，再谈怎么应答；只应答抓来的那一条，既没有覆盖全部入站流量，也没有解决帧里那些只能在本进程内成立的句柄值。

「在本进程铸出邀请」这条路已经量到很细，也量出了它为什么不能靠拼装。`shim+0x21F5A0` 是整条序列（`0x208E30` 建通道 → `0x1CBA30` 填 endpoint state → `0x209520` 序列化邀请 → `0x1F0660` wrap 平台句柄 → `0x1EFE50`/`0x1EFDD0` → 打桩掉的 `0x17F7B0` 起对端 → `new(0x18)+0x1BFB00` 存 `proxy+0xa8`）。从进程外数它自己的 call site（`mintwatch.py` 4ms 轮询各 trampoline 的计数）可以直接读出死在哪一步：`mint-mkchan`/`mint-mkstate`/`mint-mkinv` 各一次、`mint-wrap` 从不到达，所以死点在序列化器内；再往里一层看到它走 grow 分支（新 state 游标为 0，`0x208D1F` 跳到 `0x208DF3` 载回 pre-grow 游标、只跳过那次句柄 push），然后渲染数字、拼 `0x4FFA10` 的 `mojo-platform-channel-handle` 字面量、赋进调用方的 fbstring 后返回不释放任何东西。把序列化器整段打桩（`MINTSKIP=serialize`）之后剩下的每一步都被走到，这证明序列其余部分与打桩的 spawn 都是好的。

再往下读一层，`shim+0x1F5A00` 的真面目与最初判断不同：它不是 fbstring 赋值，而是一个字符串工具——解析一对 pair、把两个串拼起来、再剥掉前导 `-` 或 `/` 之后拷贝。它的整段前导符号校验被模块全局 `shim+0x5CCC88` 门控（`movzx eax,[0x5ccc88] xor rax,3`），而这个字节在整个镜像里**没有任何写者**（4 处读、0 处写），两宿读出来都是 0，所以校验一定会跑，任何失败都落到同一个 `0x1F61F7` 的 `ud2`。把那个字节写成 3 让校验跳过，退出码就从 `0xC0000005` 访问违例变成 `0xC0000409` 栈 cookie 中止——这说明执行确实走到了尾部刚分配的那块缓冲，并且写超了它：数拼接之后那四个调用，memcpy、std::string 构建、文本构建各一次而 release 从不，正是一次「拷贝跑过了校验本该算出的长度」。所以那段校验不是可有可无的，它算出来的长度就是拷贝要用的长度；跳过它只是把一次干净的失败换成一次 cookie 中止。这也是为什么剩下的路线只能是 shipped 的入口本身，而不是绕开它。

但「父端没人读」这个说法本身后来也被测量纠正过一次，纠正方式是去数宿主自己持有的管道句柄。在 `InitCore` 造通道的那棵树里枚举宿主名下的全部命名管道：launch 之前 4 条（`solo-<pid>-<ms>` 的 server/client 一对，加一条 mojo 的 server/client 一对），launch 之后 6 条，其中那对多出来的以 `mojo.<browser-pid>.<instance>.<random>` 命名。紧接着的观察给出一条硬事实：`LATE h=0x3bc got=112 head=1000000070000000…18001400…48000000…19000000…`——宿主在 launch 返回的同一毫秒就能从自己名下某个句柄里读出那 112 字节，而 shim 自己的 `ReadFile` IAT 整轮仍是 `hits=0`。所以父端不是「没有人能读」，而是「没有人去读」；这也解释了为什么此前所有「读侧为零」的结论都成立却不说明问题——它们测的是 `pipescan4.dup` 快照那一刻的 `ReadDataAvailable`，而帧在快照之后才写进去。

同一次枚举当时还给了第二个结论，但那条结论后来被自己的测量推翻，留下来是因为它错了整整一轮：当时判定那 112 字节被写进的管道**两端都在宿主进程里**（server `0x3fc` 与 client `0x3bc` 名字同为 `mojo.<host-pid>.38956.…`），据说是 bring-up 用 `CreateMessagePipe` 造出来的进程内对。真正的错处是名字比较：一次运行里把宿主自己 IAT trace 打出的写目标与读者 attach 的名字一起打印，前者带 `\Device\NamedPipe\LOCAL\` 前缀、后者不带，于是同一个名字被判成两条管道。

剥掉前缀再比就是同一串：`harness wrote to : mojo.22772.37948.15281250357899029763` 与 `reader attached  : mojo.22772.37948.15281250357899029763 server(pid=22772 h=0x330) client(pid=6836 h=0x3c0)`，`same pipe: True`。所以这条通道本来就是跨进程的（server 在宿主、client 在浏览器），浏览器确实收到并消费了 launch 帧；那次枚举真正测到的另一件事反而是缺陷本身——同一运行里前 8 帧在 launch 之前就已排好队、被一次性抽走，launch 写入之后 14 秒内该通道再无任何新帧（第 9、10 帧分别在 `launch+14.3s` 与 `launch+44.3s` 才到）。`ParentChannelNote` 与 `TestParentChannelNoteRecordsWhereTheFrameLands` 现在同时钉住正确结论与「不得再出现『两端都在宿主』『浏览器读不到』」两条旧断言。

「没有人去读」这句话后来被再往里问了一层：宿主里到底有没有读者，以及它是谁。这个问题此前答错过两次，错法一样——都是拿一张表在错误的基址上读、或拿一个没有 `PROCESS_VM_READ` 的句柄扫内存，于是「什么也没找到」与「shim 里没有读者」长得一模一样。按实现基址扫提交区、找 `shim+0x4E40F0` 的 8 字节值之后，答案就摆在眼前：bring-up 第一秒内就构造了三个读者对象，每个在 `+0xA8` 里各有一个管道句柄、在 `+0x38` 里有一个非空的重投递槽。

```
obj=0x13f0000b0500 +0x38=0x13f00015c430 +0x68=shim+0x4E4790 +0x70=shim+0x4E4CE8 +0xA8=0x3c8 +0x110=4 +0x118=2 +0x120=2
obj=0x13f0000b0f00 +0x38=0x13f00015c2d0 …                                  +0xA8=0x2f0 +0x110=4 +0x118=3 +0x120=3
obj=0x13f0000b1180 +0x38=0x13f00015c380 …                                  +0xA8=0x3c0 +0x110=4 +0x118=1 +0x120=1
```

对象的表是 `shim+0x4E40F0`，它的 slot 0 是 `shim+0x123610`；`shim+0x4E4098` 是另一张表，slot 11 里恰好也是同一个函数，把两张表读成一张就是此前「reader 是 `0x4E4098` 的 slot 11」那句话的来历。`shim+0x123610` 造一个 0x38 字节任务、把 execute 指向 `shim+0x124190` 后投递；而 `shim+0x124190` **不是循环**——它对 `[object+0xA8]` 做一次 `ReadFile`、把 `+0xD8` 置 1，然后调 `shim+0x114720(task, 0)`，后者只在 `+0x38` 非空时才重投递。所以「每一代只进入一次」是这条任务体的正常形态，不能当作读者停了。

真正把字节写到线上的是另一个函数：`shim+0x124410` 走读者的队列，对每条 entry 经 `[entry+0x58]` 的虚调用渲染，再用 `WriteFile` 写进同一个 `[object+0xA8]`。把两次扫描放在同一个宿主上就接上了：t=7s 到 t=11s 之间，只有 `+0xA8=0x2F0` 那个读者的队列从 3 掉到 0，而 `0x2F0` 正是 IAT trace 报出的那条 112 字节帧的出口句柄。也就是说读与写都真的发生了，浏览器仍然拒收——原因不在传输、不在有没有人读，而在这条帧不是本进程铸出来的（见下面的铸造链）。这套实测已经进仓库：`internal/wxshim/reader.go` 与 `reader_test.go` 钉住表的归属、`0x130` 分配内的全部字段偏移、以及「`0x2F0` 那个读者把队列排空」这条把读者与出口句柄连起来的样本。

再往下一层，把计数器挂到**正在跑的那个**读者上，得到的是另一组数字。在完成 bring-up 后再发 launch 的宿主里，`shim+0x124190` 与它两个 `shim+0x114720` 调用点（`0x124344` 读完分支、`0x12424A` 未就绪分支）整轮读数为 0，而同一个管道句柄照样被读（先 2 次、后 5 次），`shim+0x124410` 交付 2 次。在入口处记下返回地址就把调用者点名了：`shim+0x123EB0` 由 `shim+0x1C4A13`（属 `0x1C48F0..0x1C4B1A`，函数体是三次连着的、经 mojo 派发槽的间接调用）进入；`shim+0x124410` 只由 `shim+0x1239F0`（即 `0x1239EB` 那条 call，属 `0x1237D0`，本读者自己 vtable 的 slot 2）进入；读路径的交付点 `0x1240D9` 和任务体的 `0x1242A0` 一次都没走到。结论是 `shim+0x123610` 造的那个对象不是服务浏览器通道的那条路，真正跑的交付是 vtable 操作而不是「把读到的结果交出去」。把计数器挂在结构描述的那个读者上、而不是正在跑的那个上，得到的零与「在错误的基址上读 vtable」是同一种自信的零——`ReaderFamilyNote` 把这条连同两次撤回一起钉住了。

再把入口的实参也记下来，最后一处含糊就没有了：家族函数恒定以 `rcx=读者对象`、`rdx=缓冲描述`、`r8d=0x70` 进入，而全进程唯一跑过的交付来自 vtable 那条路、带的是 `r8d=4`。这个差异值得警惕而不是当成长度：`ReadFile` 的字节数来自 `0x12406C` 取到的任务，不来自这个实参，所以 `r8d` 是入口带进来、再被逐条比较的身份值。据此可以把零的含义改写清楚：读路径**读到了**那条帧，然后在 `0x123FD4`（把条目的 `+8` 与它做 qword 比较）上判成不匹配，跳到 `0x1240E6` 置 `[rdi+0xB9]=1` 后从释放路径退出——这在外部看起来与「队列是空的」完全一样，正是前几轮反复误判的地方。`0x70` 究竟是不是某种长度，这一组样本证明不了，所以代码与注释里都不给它起这类名字。`ReaderFamilyIdentityTestOffset`/`ReaderFamilyRejectOffset`/`ReaderFamilyServedLength`/`ReaderSlotDeliverLength` 与 `TestReaderFamilyRejectionIsPinned` 把这四个数钉住，并断言两条交付的长度不得相等、拒绝点必须落在比较之后而在交付调用之前。

把比较本身录下来，才把「不匹配」这个说法也换成了字节。在比较之前那条 `call`（`0x123FCF`，因为 4 字节的 `cmp` 装不下 5 字节跳转、切开它会破坏比较）上记下分支真正读的四个数，完成 bring-up 后再发 launch 的宿主给出：

```
item8=0x70  want=0x70  queued=1  cap=0x4  end=0x1  flag9=0x0
```

身份是相等的，环不空（游标 1、容量 4），拒绝标志也是 0。所以拦住交付的不是 `0x123FD4`，而是紧随其后的第二处比较，而它的原样字节说明了它的意思：`0x123FDE` 把游标从 `+0xA8` 取出，`0x123FE5` 与 `+0xB0` 比较，`0x123FEC` 是 `jne 0x1240B9`——**两者不等才跳去交付尾**。相等则落到 `0x123FF2`，把刚取出的条目用它自己的 vtable slot 0（`edx=1`）释放掉，从 `0x12400B` 返回。

于是「消费一条、交出下一条，所以单帧必然送不到 handler」是这里的第一个解释，它被实测推翻了：`LAUNCH_REPEAT=2`、`LAUNCH_GAP_MS=5` 让环里排上两条，读到的四个数变成 `queued=2 cap=0x4 end=0x2`、`flag9=0x0`，而读路径的交付点**仍然是 0**。两条并不改变结果，所以这条分支不是在等下一条；在每一次采样里，比较那一刻的游标与结束标记都相等——相等落空是常态而不是边角情形。游标与结束标记为什么始终同步，这才是当前真正未知的一点，把它点明比再给一个猜测有价值。

这段连同它的两次撤回都钉在 `ReaderFamilyRingNote` 里，`TestReaderFamilyRingNoteKeepsTheTwoObjectsApart` 之外的两个测试要求它既保留四个数、指令序列与两帧结果，也保留那句被推翻的原话并标明它是错的——记得旧结论的人需要能读到它被点名反驳，而不是只发现它消失了。`TestReaderFamilyRingSitesArePinned` 另外钉住「先自增游标、再比身份、再走分支、最后到交付尾」这个次序。

把 `+0xA8` 也写进记录之后，先前被当成同一个读者的两个对象分开了：家族入口那一处读出来是 `0x2`，交付那一处读出来是宿主进程里的管道句柄 `0x300`。这不是同一个字段的两种看法——两个站点的指针本身不是同一个东西：入口拿到的是 `+0x70` 那个 policy 子对象（`0x123ED0` 的 `sub` 把它减回去才得到对象基址），所以它的游标在对象上是 `ReaderFamilyCursorOffset`；而 `+0xA8` 落在对象上时是 `ReaderPipeOffset`（管道）。同一个数字在两个类里意思不同，在错误的站点上读它会得到一个看起来很像数据的小整数。

这条偏移错误本身也赔过一次：`ReaderFamilyRingOffset` 到 `ReaderFamilyRejectFlagOffset` 五个常量最初是照 `rdi` 相对记的（`0x098/0x0A0/0x0A8/0x0B0/0x0B9`），于是外部探针到对象的 `+0xA8` 上找游标，找到的是管道句柄，然后把一个环上界写进了那根管道。改成对象相对之后它们分别是 `0x108/0x110/0x118/0x120/0x129`，恰好就是 `0x4E40F0` 那个读者类报的容量、排队数、队首与已交付标志——两个类一直在描述同一族字段，只是从不同基址看。现在的测试直接断言这两套描述不许漂开（`cursor == ReaderQueuedOffset`、`end == ReaderQueueHeadOff`、`cap == ReaderCapacityOffset`），并且断言游标不得与 `ReaderPipeOffset` 重合。

推结束标记那条路也试了：定位到三个读者，每个都有一根管道、游标与结束标记恰好相等、容量 4，三次写回都读到同样的值，然后宿主在 launch 之前以 `0xC000001D` 死掉。说明「游标 == 结束标记」是 shipped 代码依赖的不变量（`0x124175` 到 `0x124181` 那几个 `int3/ud2` 就是为它不成立准备的），这个零不是能从外面撬开的门。

而管道让「交付确实发生了」这件事第一次有了对象：在两帧那一轮里，IAT 计数器在句柄 `0x300` 上记到三次 112 字节写，交付读者报的 `pipe` 也是 `0x300`——宿主对浏览器并不沉默，它用同一种 112 字节信封（`0x10` 处仍是固定的 `0x0018` 块长字）回了三次。仍然是 0 的是读路径自己的交付点 `0x1240D9`：宿主发来的那帧被取走、被认作自己的、然后被释放而没有回答，三次无关的交付则从 `0x1239EB` 那条 vtable 路走在同一条管道上。这条记在 `ReaderPeerNote` 里，`TestReaderPeerNoteKeepsTheTwoObjectsApart` 钉住两个数与那句「取走、认出、然后释放而没有回答」。

想逐字节看那三次交付而给交付路径自己的 `WriteFile`（`0x1244BF`，六字节的 `call [rip+disp32]`）下探针，两次都让宿主在第一次触发时以 `0xC000001D` 死掉——一次是替换只覆盖了五字节、把原指令的 disp 字节接到跳板尾部，一次是跳板内空指针跳过的位移算错落进了尾部中间。这个探针被删掉而不是修好：它要证明的事已经从另一侧测到了（交付读者的 `pipe` 等于宿主的写句柄，IAT 计数器在同一条句柄上记到那三次写），一个每次尝试都赔上一个宿主、而答案是既定事实的探针，比没有探针更糟。

这条通道的归属后来第一次被真正问住内核，而不是靠名字推断：把宿主自己报告的写目标名拿到句柄表里逐条比对（只在宿主树 pid 里找，且用后台线程，因为一次全表遍历约 19 秒、比浏览器一代还长），宿主还活着时的那一刻采样得到的两端恰好是一对：

```
pid=38712 role=host     h=0x344 avail=0 quota=0 state=3 end=1
pid=7900  role=browser  h=0x388 avail=0 quota=0 state=3 end=0
```

所以在「宿主 server、浏览器 client、跨进程、且帧确实写进去」这一层上不再有疑问。剩下的疑问是「持有者是不是拥有本次会话的那一代」——因为换代后的进程可以用同名不同值的句柄持有同一个管道名，效果与「读到之后不理」完全一样。这条也用同一条时钟关掉了：一次运行里记录每一代浏览器的出生时刻、**真的**装了写钩子并且写过平台帧的那些进程（`armed=True` 才算，未装上的一律不算「没写过」）、以及 launch 时刻持有该 client 端的进程。

```
pid=17096 born= 0.15s armed=True  wrote=135  holds_launch=False
pid=10656 born= 5.81s armed=True  wrote=106  holds_launch=True
pid= 2356 born= 8.54s armed=False wrote=  0  holds_launch=False   （另有 20 代，全部未装上）

launch pipe  mojo.17344.21276.7692893185871610448
  pid=17344 host    h=0x348 end=1 wrote=0
  pid=10656 browser h=0x3bc end=0 wrote=106
```

这一段之后还连着两次撤回，都留在文档里，因为两次都是被自己的测量打掉的、且都看着很像结论。

第一次撤回：「那个进程从不服务这个句柄」是错的。按管道逐一统计 `NtReadFile`/`NtWriteFile`（同一个名字的六条管道分开算，不再混成一条族）显示浏览器在那条 launch 管道上 `reads=8 writes=19`——5.775s 写 80 字节 greeting，6.6s 前后写几十帧，launch 返回的那一瞬间（11.632s）连写五个 112 字节帧；同时它在那条管道上的每次读都报 `want=4096 info=0`。当时把它读成「读了但什么也没看到」，其实不是：重叠句柄上的 `NtReadFile` 在提交时返回 `STATUS_PENDING` 并把调用方 `IO_STATUS_BLOCK` 的 `Information` 留成 0，真正传输长度要等完成从端口取出时才出现。`want=4096 info=0` 恰是**健康的**重叠读在提交时刻的样子，所以那个计数从来没测到它声称测的东西。

第二次撤回：剩下的解释是「宿主写的 server 端与浏览器继承的 client 端属于两个只是同名的管道实例」。这条可以直接问内核——`FILE_PIPE_LOCAL_INFORMATION` 带 `MaximumInstances` 与 `CurrentInstances`，两端都报 `cur=1 max=1`：一个实例、一个对象、两个端，没有第二个对象可以骗人。

真正决定投递的是队列深度。以 20ms 轮询两端 `ReadDataAvailable`：

```
LAUNCH-AT t=12.139s
  pid=22120 end=1 avail=0 cur=1 | pid=11844 end=0 avail=0 cur=1   （首次采样 t=12.678s）
```

launch 之后的第一次采样，两端队列都已空。所以帧是被**消费**了，不是滞留；消费方就是浏览器的 client 端。这条把「帧没送到」整类解释都关掉了：缺陷在浏览器消费之后——也就是 `ParentReaderNote` 里说的那个 mojo node。**后来在一个调用点上做复制才看清消费方是谁**：把 `shim+0x124080`（`0x123EB0` 那个读者家族里的 `ReadFile` 调用点）换成跳板、跳板再调同一个 IAT 槽 `shim+0x58BA38`，每次运行都命中 4–6 次，报出 `handle=0x2f4 asked=4096 ov_status=0x103 ok=0 count=64 event=0x0`。这条读数把两次误读同时纠正了：**该站点在影子空间里传的不是 `lpNumberOfBytesRead` 而是 `lpOverlapped`**（`ReadFile(h,buf,len,lpNumberOfBytesRead,lpOverlapped)`，站点在 `0x12407d` 把 `r9` 清零，所以第四个参数是那个 0，第五个才是 OVERLAPPED），于是它的第一个 qword 是 `OVERLAPPED.Internal`——状态码而不是长度：**此前连续三轮被当成字节数的 259，是 `0x103 = STATUS_PENDING`**。所以该站点的诚实读法是「读者把读提交出去了，跳板拿回控制时它仍未完成」，这与 shim 紧随其后的那句 `GetLastError == 997` 判断完全一致。`OVERLAPPED.InternalHigh`（`+8`）才是传输计数，且只在完成之后才有效，pending 时它装的是上一次完成留下的数（实测 64，恰好等于缓冲里第一条记录的载荷长度，因此不能当成本次调用的证据）。缓冲窗口本身仍值得打：里面确实是 applet 形状的记录，这条排除了「这条通道上什么都没动」。所以「宿主从不读自己的 server 端」这条早先的判据**不成立**：同一个 IAT 槽 `shim+0x58BA38` 在现在的配方里每轮都命中，早前那轮 `hits=0` 只能说明那一轮的读者没跑起来，不能推广成「宿主从不读」。`ParentChannelNote` 现在同时保留这三次递进的数字与「不得再出现」的旧断言（`never registered with the browser`、`never services the handle`、`A name is a string, not a pipe identity`），`TestParentChannelNoteRecordsWhereTheFrameLands` 用正向断言钉住 `reads=8 writes=19`、`cur=1 max=1`、`avail=0 on both`、`delivery is not the defect`。

同一件事在整棵树上复查过一次，两次独立运行结论一致。launch 之后约 1.5 秒做一次全树句柄遍历（`walked 2282 handles across 4 pids`），把每条命名管道的两端、实例数、队列深度一起打出来：

```
pid=7852   h=0x350  end=1 avail=0 cur=1 max=1 state=3 mojo.7852.33188.18268204863216403131 <== launch
pid=30692  h=0x390  end=0 avail=0 cur=1 max=1 state=3 mojo.7852.33188.18268204863216403131 <== launch
pid=7852   h=0x148  end=1 avail=0 cur=1 max=1 state=3 solo-7852-724849
ends holding unread bytes: 0
```

`ends holding unread bytes: 0`——整棵树里没有任何一端还压着未读字节。这一步没有发现新缺陷，但它把一个容易漏掉的不对称排除了：launch 帧与浏览器 emit 的报告帧不一定走同一条管道，只盯 launch 那条看不到「报告帧被压住」。既然全树为零，报告帧同样是被消费的。

测量本身也进了仓库，而不是只留在临时脚本里：`ChannelEnd` 现在带 `Instances`/`MaxInstances`/`State`（与 `Avail` 同一次 `FILE_PIPE_LOCAL_INFORMATION` 读出，保证四个字段描述同一瞬间），`NamedChannel.Unread()` 只返回还压着字节的端，`NamedChannel.SingleInstance()` 回答「同名是否等于同对象」。`TestChannelUnreadNamesOnlyTheEndsHoldingBytes` 与 `TestChannelSingleInstanceSeparatesAReusedName` 钉住这两个判断，`Describe()` 也把 `cur=… max=… state=…` 一起打出来。

`capx/internal/wxhost/channels.go` 与 `channels_windows.go` 用一次 `NtQuerySystemInformation(64)` 枚举句柄表，逐句柄 `DuplicateHandle` 后 `NtQueryObject(1)` 取内核名、`NtQueryInformationFile(24)` 取 `FILE_PIPE_LOCAL_INFORMATION` 的 `NamedPipeEnd` 与 `ReadDataAvailable`，再按名字把两端归到进程上，最后 `CrossProcessPipes` 只留下两端分属不同进程的通道。`GET /api/wxhost/channels?id=…` 与 MCP 的 `capx_wxhost_channels` 就暴露这一步，返回每条通道的 `server(pid=… h=… avail=…)` / `client(…)` 与 `cross_process`——浏览器真正继承的就是这条跨进程通道（server 在宿主、client 在浏览器），而 `CrossProcess` 这个字段的意义正在于：**名字本身分不出进程内对与跨进程通道，比名字时必须先归一化**。`ChannelScanNote` 与 `TestChannelScanNoteKeepsThePrefixCorrection` 把这条（以及那次前缀误判）写死在代码里，`TestNamedChannelsSeesARealHostPair` 则用测试自己开的一对真管道跑通整条路径（句柄表 → 复制 → 取名 → 判端）。

选通道之后还要能把那一端拿到手，否则读者只能按名 `CreateFile`——而按名打开永远得到 client 端，帧却落在宿主手里的 server 端，于是「连上了却什么也没有」与「从来没有帧」完全同形。`capx/internal/wxhost/duplicate_windows.go` 就是这一步：`DuplicateServer` 拒绝两端同进程的通道（那正是宿主自己那对），`DuplicateEnd` 用 `OpenProcess(PROCESS_DUP_HANDLE)` + `DuplicateHandle(SAME_ACCESS)` 把 server 端复制进读者进程。`capx/internal/wxshim/parentchannel.go` 在此之上做选择：要求恰好一个 server 端且属于宿主、至少一个 client 端属于别的进程，并优先返回 `avail > 0` 的那条；`ErrNoCrossProcessChannel` 与 `ErrNoParentChannel` 刻意分成两个错误，因为「bring-up 没跑」和「跑了但每条通道都只有宿主自己两端」需要不同的处置。`-mode parent-read` 因此有了第三种形状 `-host-pid <pid>`：等通道出现（`WaitParentChannel`，150ms 轮询，因为浏览器大约每 5 秒换代）、复制 server 端、再按声明长度切帧。

把这条路径接到活宿主上，暴露了最后一个真 bug，也让整轮调查第一次拿到帧。此前 `ParentReader` 用普通 `windows.ReadFile` 同步读，而对端句柄是 `FILE_FLAG_OVERLAPPED` 打开的（宿主的平台通道就是），`DuplicateHandle` 会保留这个属性——在重叠句柄上同步读**不阻塞也不报错，而是返回成功、传输 0 字节**。于是「通道里有 112 字节在等」与「通道已关闭」在读者眼里完全一样，每一次尝试都得到一个空帧列表。修法是把读改成重叠操作并在事件上等待（`GetOverlappedResult`），只在句柄回答 `ERROR_INVALID_PARAMETER` 时退回同步读。实测同一棵树、同一条通道（`server(pid=31932 h=0x320) client(pid=9088 h=0x39c)`）：修复前的 `frames: []` 变成一窗十帧——`total=112 … w10=0x00140018 w18=14` 到 `w18=24`，夹着两条 `total=128`，最后一帧 `total=184`。这十帧里 `0x18` 从 14 递增到 24，`0x10` 在 `0x0018`/`0x0080`/`0x00b8` 之间变化，正好印证 `BodyNote` 记下的「没有哪个头字段能区分帧的种类」。`ParentChannelReadingNote` 与 `TestParentChannelReadingNoteKeepsTheOverlappedTrap` 把这个陷阱留在代码里，因为删掉重叠路径会让空帧列表原样回来。

接上活宿主之后还暴露了第三个陷阱，它不在读取路径上而在命名上：`ParentFrame` 最初把偏移 `0x10` 和 `0x14` 起名成 `Size` 和 `Flags`，实际打印出来是 `size=1310744 flags=0x0`——`1310744` 就是 `0x140018`，也就是同一个 `0x10` 双字被 `Word10` 又印了一遍，`Flags` 则是紧邻的 `0x14`。一次真实读取就把这个自造语义揭穿了，而这正是本项目此前几次误判的同一种来源：**先给一个还没有被协议证实的字段起名，再用这个名字推理。** 现在结构按偏移命名（`ID`/`Word10`/`Word14`/`Word18`），`TestParseParentFrameReadsEachOffsetOnce` 逐个偏移钉死布局，`ParentFramesNote` 也把「命名陷阱」写进注释。同一个动作还暴露了时序要求：这些帧在 launch 之前就已排好队、被浏览器随到随取，所以在 `launch rv=` 之后才挂上的读者看到的是空队列；`TestLiveReadFrames` 因此必须在 `bringup rv=` 与 launch 之间的 `PRELAUNCH_MS` 窗口内挂载，否则它会「成功」地读到零帧并把缺陷藏起来。

把「让宿主自己拿一条通向浏览器的通道」这条路逐档拆开之后，得到的是一组边界而不是一组参数，它们现在已经写进 `capx/internal/wxshim/platformbind.go` 的 `PlatformBindingNote`。bring-up 的真入口是 `0x35E940`，它把 wrap（`0x24C560`）和 bind（`0x35EA50`）连着做；分开调时，wrap 对「另一端在浏览器进程里」的句柄完全成功——`host+0x30` 收到句柄值、`host+0x38` 收到 `0x376DD0` 从 TLS 回退拿到的运行时上下文，而 `0x35D540` 因为 `0x35D5DB` 见 `+0x30` 非空就整段跳过，`0x35D61D` 那对 `CreateMessagePipe` 根本没被建，整轮零 fault 且任务体照常命中。同一个句柄交给 bind 则在 `0x24C600` 内崩，崩点上用来当目标的寄存器是 0（`rdi=0`，`inbound target has no impl`），而它真正解引用的是句柄值本身——`0x12523C` 是 `mov rax,[rdi]; mov rax,[rax]`，即把 `holder+0x10` 当 C++ 对象取 vtable slot 0。所以此前每一次 bind 崩溃都是**类型错误**，不是通道选错、不是序列守卫、不是时序。

`0x2098A0`（`0x35D540` 用来造对的那个工厂）并不交出句柄：每个输出槽收到的是 vtable `shim+0x4E4778` 的堆对象（构造器 `0x149510`）。把这种对象而不是裸句柄交给 wrap+bind，bind 四十多轮里第一次正常返回，`host+0x20`/`+0x28`/`+0x48` 全部被填好、任务体照常命中。但把该对象整段扫一遍找 `FILE_TYPE_PIPE`，一个都没有；把真管道句柄写进 `0x149537` 清掉的那个槽 `+0x10`，会直接卡死在 `mutex.cc`。也就是说这个工厂造的是**没有 OS 传输的进程内 mojo MessagePipe**，改参数不能把它变成通向浏览器的通道。

最后的定位是反面的：官方客户端确实持有那条共享通道（某次会话里对象 `131781` 的持有者是 `{Weixin.exe, browser}`，客户端侧句柄 `0x9C8`），但从 manager、browsing service、applet host、remote、command、receiver 六个根出发、到三层深、三千多个对象、qword 与 dword 两种宽度都查过，**那个句柄值一次都没出现**；mojo core 指针 `shim+0x5CCD58` 在官方客户端里和我们这里一样是 0。改成整进程扫描也无处可藏：693 MB 已提交内存里按 qword 只命中 23 处，其中 12 处在 KERNELBASE 的代码常量、2 处在 PROPSYS、1 处在 iertutil，剩下 8 处都在私有页上、是被一串其它小句柄值和属主指针包围的句柄记账数组，没有一处是「首字段为 vtable 的对象」。所以句柄活在 WMPF 对象图不暴露的 mojo 结构里，靠改 `host+0x20` 上的字段永远替代不了它——通道只能从拥有它的 mojo core 那里经邀请路径取得。

而 applet host 上其实有**两对** connector/remote，这一点把「通道问题」和「结构缺失」彻底分开了。官方客户端读出来是：`host+0x20`/`host+0x28` 是一对（connector vt `shim+0x4e0de0`、remote vt `shim+0x4e0ec0`），`host+0x50`/`host+0x58` 是另一对，vtable 完全一样。差别在 remote 的 `+0x20`：**pair A 的 remote `+0x20` 是 0，pair B 的 remote `+0x20` 是一个活的派发记录**——`+0x08/+0x10/+0x18/+0x20` 四个 shim 内函数指针（`0x3618e0`/`0x361950`/`0x1a82b0`/`0x36d330`）、`+0x30` 回指 connector B、`+0x40` 是内嵌子对象的 vtable `shim+0x4e0ee0`、`+0x58` 是 ASCII `wechat_`。两对不是互为副本，不能互换。

我们的宿主只建出 pair A：`host+0x50` 与 `host+0x58` 每一轮都读成 0。applet host 的构造器 `0x35D320` 对第二对只做了清空（`lea rcx,[rsi+0x50] / call 0x3613c0`，而 `0x3613c0` 是个 0x20 字节的**清零**初始化器，不是构造器），它确实写了这一对的邻居 `[rsi+0x70] = shim+0x4e4ff0`——这一项在我们宿主上是正确的，所以构造器本身跑过了，缺的是后面那次填充。

因此「launch 走不通」不能再读成 pair A 的通道问题：pair A 是完整的，且与官方逐字段一致（`host+0x48` 的命令对象 `+0x08` 正指向 remote A）。缺的是第二对，以及建它的那段代码。

第二对不是 bring-up 建的，是**一条入站消息建的**，链路已经整条追出来：`0x46CAD0` 把派发表 `0x4E4EC8` 交给 `0x3E24B0`（mojo binder）注册，表的 slot 8 是 `0x223310`；`0x223310` 先要求 `[rcx+8]` 非空（即有已绑定的宿主），然后调路由 `0x100B50`，后者按 `[[rdx+0x18]+0xC]` 的三个 id 分派（`0x27670`、`0x5D3E285`、`0x1AF0FC0C`），并在返回前调 `0x376860` 建出落在 remote B `+0x20` 的那条派发记录——vtable `shim+0x4e0ee0`、四个函数指针、回指 connector B 的 `+0x30`、以及 `+0x58` 的 `wechat_`。`0x223310` 没有任何静态调用者，只能从那个 slot 进。

所以官方客户端里那条记录之所以存在，是因为浏览器已经往 pair B 发过一条被路由认出的消息、且宿主已绑定到 `host+0x48` 的 receiver；我们这里两个前提一次都没成立（`host+0x50`/`host+0x58` 每轮读 0）。**pair A 是出站承载 launch 命令的那条，pair B 是入站侧、按需建立的**——这也正是为什么修 pair A 的通道永远修不出 renderer。

上面那条链上每一步的计数一度全部读 0，看起来像「整段 bind 从未跑过」。这个读数是工具造成的：`patch_chain_trace` 原本在 `InitCore` **之后**才装跳板，而 `InitCore` 正是走到 mint（`0x21EF45`→`0x21F5A0`）、pack（`0x360A06`/`0x360AC1`）、守卫（`0x21F76C`）与 bind（`0x21F7F9`）的那一次调用，装晚了一个都不算。把跳板提前到 `InitCore` 之前后，同样的配方立刻在故障栈里给出 `shim+0x360ac6 <- shim+0x21f868`——`0x360AC6` 是 `0x360A80` 里 `call 0x20A8E0` 的返回点（序列化真跑过），`0x21F868` 在 bind 块 `0x21F6C0..0x21FBA3` 之内且已越过守卫。**所以「打包了空句柄」和「守卫拦下了」都不是当时的真相，真相是探针装晚了。**

真正的故障点是 runner 槽：`0x21EE93` 把 `proxy+0x1d0` 读进 `r12`，`0x21EF1E` 再写进 `proxy+0x38`，所以这两个字段是同一个东西；投递器 `0x222A80` 的头两条是 `mov rdi,[rcx+8]`（即 `proxy+0x38`）与 `lea rcx,[rdi+0x1d0]`，槽为 0 就精确地 fault 在地址 `0x1d0`——和 `0x21F868` 那次以及 `mgrlaunch` 之后那次是同一个原因。实测该轮 `proxy+0x1d0 source=… proxy+0x38=0x0 same=False`：runner 从未装到 proxy 上，序列化成功之后没有可投递的执行者。

AI 可通过 `capx-mcp` 调用 `capx_wxauto_*` 与 `capx_mobile_*` 工具。截图以 MCP 图片返回；小程序快照可带 `screenshot:true` 同时读取元素和图片。手机工具的 `serial` 在 GET 与 POST 请求中均传入目标设备。已有自动遍历按规则运行，自然语言任务由连接的 AI 客户端决策；扫码登录联动及内置 AI 任务面板仍需实现。详见 [AI 自动化连接说明](../capx-desktop/build/app-capture/AI-AUTOMATION.md)。

手机 Wi-Fi 手动代理使用电脑同一网络的局域网 IP。App 抓包页的「Wi-Fi 手机代理」可列出电脑网卡并单独开启该 IP 的代理入口，Android 与 iPhone 均可连接；它与当前 Capx 的证书、上游代理和历史共享，不更改电脑系统代理。REST 为 `GET /api/proxy/lan`、`POST /api/proxy/lan/start {"host":"电脑局域网IP","port":18090}` 与 `POST /api/proxy/lan/stop`。电脑防火墙须允许所选 TCP 端口；iPhone 还须安装并信任当前 CA。Android USB 模式仍使用 `adb reverse`，该模式中的 `127.0.0.1` 会转发到电脑。

DNSLog 默认平台为 `https://codexmercury.com`，通过 `X-API-Key` 鉴权。`POST /api/dnslog/config` 可传 `base_url`、`api_key`、`set_default:true` 设置当前用户所有新实例的默认配置；实例各自保留 payload 历史。默认配置位于 `~/.capx/dnslog-defaults.json`（可由 `CAPX_DNSLOG_DEFAULTS_FILE` 指定），Windows 使用当前用户 DPAPI 加密密钥，源码和状态接口不含完整密钥。相同平台地址不填密钥会保留已有密钥。`GET /api/dnslog/logs?page=1&page_size=20&subdomain=...` 和 MCP `capx_dnslog_logs` 分页读取日志，不生成或重置平台 API Key。已有显式实例配置仍可覆盖默认。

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
