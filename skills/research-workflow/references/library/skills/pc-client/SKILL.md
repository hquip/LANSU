> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。


# PC 客户端安全研究

这篇把 PC 客户端当成一组边界来测：**安装与更新边界、用户与提权边界、桌面 UI 与 WebView 边界、客户端与本地服务边界、客户端与后端边界、插件与供应链边界**。客户端出现一个字符串、一个端口或一个 `exported` 类只代表候选，必须追到调用者、校验点、执行身份和可复核影响。

每个功能测试前按 [业务理解规则](../../rules/business-feature-analysis.md) 由模型分析正常目的、调用者/对象、输入到真实消费者的链路及状态约束，再选择漏洞假设和观察。文件、IPC、本地服务可用相应静态或动态证据，不强套 HTTP；推测的 helper 权限、解析器或实现库不能写成事实，新证据出现就更新功能账本。

## 专项技术路由（按目标选择）

网页实际由目标服务器的截图/PDF/预览worker加载时，转 [server-browser-security](../server-browser-security/SKILL.md) 核浏览器构建、隔离和云身份。只有桌面宿主/本地桥仍属于本技能；不能用研究者本机浏览器的版本或执行结果替代目标服务端证据。

入口矩阵保留在下文；需要落地时读取相关手册，不要求每个目标读完所有平台。

| 信号/问题 | 技术手册 | 具体内容 |
|---|---|---|
| 文件、账号/租户、会话/撤权、隐私、内容、同步与完整性问题 | [references/non-rce-findings.md](references/non-rce-findings.md) | 14 类非 RCE 漏洞：触发入口、对照方法、成立条件、误报边界与回归 |
| Windows 原生/.NET、服务、驱动、MSI/MSIX | [references/windows.md](references/windows.md) | 进程树/ProcMon、加载链、Named Pipe/COM、路径归一化、安装修复回滚、IOCTL |
| Electron/CEF/WebView2/Tauri、扩展、localhost | [references/web-runtimes.md](references/web-runtimes.md) | frame/sender/导航/partition、host object、能力授权、native messaging、loopback OAuth |
| 小程序开发者工具、模拟器、内置预览、第三方项目/插件预览 | [references/preview-host-boundaries.md](references/preview-host-boundaries.md) | 预览内容、宿主网络、本机调试服务、执行上下文与宿主能力的证据关联；业务后端与宿主分别记录 |
| macOS/Linux 桌面、守护进程、权限代理 | [references/macos-linux.md](references/macos-linux.md) | XPC 身份、bookmark/TCC、Sparkle、D-Bus/FD、polkit、systemd、portal |
| 协作/网盘/IDE/远控、解析器、取消和异步重试 | [references/stateful-testing.md](references/stateful-testing.md) | 来源到消费者、状态差分、harness、Hook 归因、证据卡与回归 |

同一目标可以命中多个手册，例如 Electron + Windows updater 需要同时检查 renderer 与高权限更新服务。按可控输入、实际边界和可观察证据选择下一步；知识清单不是穷尽证明。实现细节随版本变化，手册里的官方来源用于复核对应版本。

发现文件、认证、隐私或完整性影响时，按非 RCE 手册独立验证和记录，不必先升级到代码执行才形成发现。平台手册回答入口和处理机制，非 RCE 手册回答实际影响是否成立。

## 0. 红线和结论等级

- 只测在册软件、自己的设备、自己的账号和自己的测试租户；不向真实用户推送、不修改生产安装、不接管他人的本地会话。
- 不安装持久化后门、不写启动项、不替换生产 DLL/服务、不绕过真实付费或实名记录；本地测试只用临时副本、临时目录和可回滚快照。
- `debuggable`、开放端口、明文 token、可写目录、缺少 pinning、客户端布尔值和崩溃都只是候选，不自动等于漏洞。
- 状态分开记录：覆盖 `pending/testing/tested/blocked/not_applicable`；发现 `candidate/source-confirmed/reproduced/not_reproduced`；验证层 `static/local_harness/client/backend`。缺设备/身份记 blocked，实际拒绝的测试记录为 tested 并给出结果；这些状态不是一条证据升级链。本地崩溃不直接等于 RCE。

## 1. 先识别客户端类型和边界

| 类型 | 首先确认 | 高价值边界 |
|---|---|---|
| Electron/CEF/NW.js | `resources/app.asar`、preload、`nodeIntegration`、自定义协议、远程调试 | renderer→preload→main IPC、Node API、自动更新、BrowserWindow 导航 |
| WebView2/Qt WebEngine/JavaFX WebView | 页面来源、JS bridge、导航白名单、用户数据目录、调试开关 | JS→宿主对象、`postMessage`、自定义 scheme、file/local 资源 |
| Tauri | capabilities/permissions、窗口标签、command、资源 scope、remote URL | 不可信 WebView→command→Rust/plugin→本地资源；区分允许调用与参数作用域 |
| .NET WPF/WinForms/MAUI | 程序集、反射、序列化、ClickOnce/MSIX、Windows 服务 | IPC、插件加载、配置/日志、UAC helper、证书/凭据存储 |
| Java Swing/JavaFX | JAR、类加载、反序列化、JMX、更新器 | 本地 socket、脚本/模板、插件目录、动态类加载 |
| Qt/C++/Go/Rust 原生 | 动态库、插件、配置解析器、文件/协议 parser | DLL/so/dylib 搜索、命令调用、内存安全、服务/守护进程 |
| 配套本地服务 | 监听端口、命名管道、Unix socket、系统服务、计划任务 | 认证、来源校验、调用者权限、路径/命令参数、跨用户隔离 |

## 2. 攻击面矩阵

### 2.1 安装器、更新器和供应链

检查 EXE/MSI/MSIX、DMG/PKG、AppImage/deb/rpm、差分包和回滚包：

- 更新 manifest、下载 URL、channel、代理和重定向是否绑定签名、版本、目标产品和架构；签名失败、降级、回滚和断点续传是否仍会安装。
- 安装器/更新器是否把包解到用户可写目录，是否加载当前目录 DLL/插件/脚本，是否用高权限 helper 替普通用户执行。
- 安装脚本、卸载脚本、迁移脚本、补丁脚本、首次启动钩子是否接受外部路径、参数或远程配置。
- 私有插件/主题/驱动/语言包/模型包/扩展包是否验签，依赖是否从可控 registry 下载，包内链接/符号链接/覆盖路径是否安全。

安全验证只使用自有测试包和本地签名夹具：证明签名、版本或权限校验缺失即可停止，不替换生产安装、不持久化。

### 2.2 本地 HTTP、WebSocket 和调试端口

枚举客户端启动的 `127.0.0.1`、`localhost`、`::1`、Unix socket、WebSocket、gRPC 和远程调试端口：

- 认证是否只依赖端口、随机 token、Cookie、Origin/Referer 或客户端自报 header；跨用户、跨浏览器、跨本地账户是否隔离。
- 是否暴露文件读写、命令/脚本、代理、截图、浏览器控制、导入导出、日志、升级、凭据或设备控制 API。
- CORS、DNS rebinding、浏览器跨源、恶意网页、代理环境和端口重启后 token 是否能绕过来源校验。
- CDP/DevTools、浏览器自动化、远程桌面和本地管理 UI 是否在生产构建打开。

先做只读能力列表、版本和健康检查，再做自有临时对象/固定标记；不要访问真实本地文件、云元数据或执行系统命令。

### 2.3 IPC 和本地权限边界

- Windows named pipe、ALPC、RPC、COM/DCOM、WMI、共享内存、注册表事件、服务控制器。
- macOS XPC、LaunchServices、Unix socket、Mach service、AppleScript、授权 helper。
- Linux D-Bus、Unix socket、systemd service、polkit、桌面 portal、文件锁/共享目录。

对每个通道记录：创建者、ACL、客户端身份、消息格式、重放/随机数、路径/命令参数、服务运行账户和错误回包。重点找**普通用户可调用高权限 helper**、任意用户可连接、连接后可改变配置/升级/读取凭据的情况。验证使用自有临时对象和无害固定标记，不创建持久化服务。

### 2.4 Electron/CEF/WebView2/Qt WebEngine

- `nodeIntegration`、`contextIsolation`、sandbox、preload、`remote`/旧 bridge、`ipcRenderer`/`postMessage` 的发送者校验。
- `loadURL`、`navigate`、`window.open`、自定义协议、`file://`、本地资源、下载目录和导航白名单。
- `setPermissionRequestHandler`、剪贴板、拖放、外部协议、文件选择、自动登录、Cookie、证书错误和 DevTools。
- renderer→preload→main 的 IPC 是否接受任意 channel、任意对象、任意路径或任意 URL；错误页、帮助页、OAuth 回调和深链是否进入高权限窗口。
- WebView2 `CoreWebView2` host object、Qt `QWebChannel`、CEF message router、JavaFX bridge 是否绑定来源、窗口和用户。

证据优先是：自有测试页面只能访问固定 canary、只能读自有临时文件、或只能调用无害固定标记 API。不要把浏览器提示词注入当成客户端漏洞，也不要把真实凭据写入页面。

### 2.5 自定义协议、文件关联和外部输入

检查 `app://`、`myapp://`、`web+*`、`mailto:`、`file:`、拖放、剪贴板、右键菜单、文件关联、下载后打开、浏览器扩展 native messaging：

- scheme/host/path 是否严格白名单，是否把 query/fragment 直接拼进文件、URL、命令、模板或内部路由。
- 外部打开是否绕过登录、切换租户、打开内部页面、调用高权限动作或把 token 放进 URL/日志。
- 文件名、压缩包、快捷方式、UNC/网络路径、符号链接和临时目录是否能穿越边界或触发高权限处理。

### 2.6 插件、脚本、动态库和本地执行器

- 插件目录、语言包、主题、脚本、宏、模板、模型、驱动和“自定义规则”是否能被普通用户或低权进程写入。
- Windows DLL search order、side-by-side、COM 注册、服务路径、PATH/工作目录；macOS dylib/framework/rpath/LaunchAgent；Linux `.so`/`LD_LIBRARY_PATH`/systemd 环境。
- Node `child_process`、Python/Ruby/Lua/JS 引擎、PowerShell、批处理、Java `ScriptEngine`、.NET 反射/动态程序集是否被业务输入触发。
- 日志查看器、脚本控制台、诊断/备份/转换/同步/扫描任务是否会把输入交给本地进程。

只在自有临时目录和测试副本验证加载/执行能力，用固定 canary 或可归因的计算结果。必须确认结果来自哪个上下文、实际加载模块和宿主 sink；页面算术不能证明原生执行。不要替换系统 DLL、写启动项或建立持久化。

### 2.7 凭据、会话和本地数据

检查 Windows Credential Manager/DPAPI、macOS Keychain、Linux Secret Service/libsecret、SQLite、LevelDB、IndexedDB、Cookie、日志、崩溃转储、缓存和剪贴板：

- 机密是否明文、可被同机普通用户读取、跨账户复用、写入日志/URL/诊断包或随备份导出。
- 加密密钥是否与客户端一起硬编码，是否只依赖本机标识，是否能解出自有账号 token。
- 注销、切换账户、共享电脑、多用户目录、云同步和自动填充是否清理或隔离。

验证只使用自有账号和打码后的单个 canary；拿到可用凭据后只做一次身份确认，不横向、不导出他人数据。

### 2.8 服务、计划任务和提权 helper

- Windows Service、Scheduled Task、Run/RunOnce、Startup、WMI permanent event；macOS LaunchDaemon/LaunchAgent/Login Item；Linux systemd/cron/autostart。
- 服务路径、参数、工作目录、配置、日志、临时目录和更新目录是否普通用户可写；服务是否无引号路径、弱 ACL、可替换 DLL/脚本。
- UAC/elevated helper、SUID/capability、polkit、sudoers、授权工具是否只校验 UI 而不校验调用者、对象和参数。
- 升级/修复/卸载/备份恢复是否从低权进程接受高权动作。

只验证权限、路径和服务身份；使用自有测试副本的固定标记，不创建持久化、不开启远程访问、不改系统安全策略。

### 2.9 文件、协议和本地解析器

检查 PDF/Office/OLE、图片/字体/音视频、字幕、压缩包、模型文件、PCAP、日志、XML/YAML/JSON、序列化对象、更新 manifest 和自定义二进制协议：

- 解析器是否由高权限服务处理，是否有外部 include、脚本、宏、插件、路径、临时目录或网络回调。
- 解压是否防 Zip Slip、符号链接/硬链接、覆盖、设备文件和大小/递归限制。
- 崩溃、超时和异常栈是否可稳定复现；内存安全候选需本地 harness、版本和最小样本，不把崩溃直接写成 RCE。

### 2.10 后端接口和客户端信任边界

客户端的套餐、实名、`isVip`、角色、设备归属、签名、版本、风控、更新状态和本地 feature flag 都要回到服务端验证：

- 改客户端布尔值只能证明 UI 可改；必须检查服务端 API 是否仍允许受保护动作。
- 用 A/B 自有账号、测试设备和自有对象做对象/租户/状态差分。
- 签名、加密、证书固定和混淆只是门槛；合法请求能由客户端发出时，就应继续追服务端授权和业务逻辑。

### 2.11 浏览器扩展、PWA 和本地 Agent

- MV2/MV3 `permissions`/`host_permissions`、content script→页面→background/service worker→native messaging 的消息边界。
- `web_accessible_resources`、外部页面可控消息、扩展存储/同步、更新 URL、调试端口、代理/VPN/下载/剪贴板/屏幕权限。
- PWA service worker、Cache/IndexedDB、离线同步、Push、协议唤起、manifest scope、跨账户缓存和注销清理。
- SDK/Agent 的 OAuth redirect、嵌入式 secret、遥测/崩溃上报、远程配置、插件/模型下载和本地 helper。重点看回调校验、租户隔离、token 生命周期和是否把远端内容交给本地执行器。

只使用自有扩展、测试域名和本地 canary；扩展能读页面或发消息不等于漏洞，必须证明越过 host/用户/对象边界或触发高权限本地 helper。

### 2.12 Windows 专属面

- Win32 消息、窗口句柄、剪贴板、拖放、Shell extension、预览处理器、缩略图处理器、文件关联和 URL protocol handler。
- Named Pipe、ALPC、RPC、COM/DCOM、WMI、BITS、印刷/扫描服务、虚拟网卡、VPN helper、证书服务和驱动安装器。
- Service binary path、服务参数、服务 ACL、Scheduled Task、MSI repair、MSIX/AppX capability、UAC manifest、AppContainer broker 和 Windows Credential Manager。
- DLL search order、side-loading、manifest/SxS、PATH/当前工作目录、COM 注册和可写安装/更新目录。
- Office add-in、Outlook add-in、shell command、PowerShell profile、脚本宿主和安全软件/输入法/远程控制插件。

重点是普通用户是否能影响高权限服务启动参数、DLL/插件、任务定义或 IPC 消息；只在隔离测试机和自有副本确认加载或权限边界。

### 2.13 macOS 专属面

- LaunchAgent/LaunchDaemon、Login Item、SMAppService、XPC service、Mach service、AppleScript、Automator、快捷指令和系统扩展。
- App Sandbox、entitlements、TCC（文件/屏幕/麦克风/辅助功能）、Security-Scoped Bookmark、App Group 和 Keychain access group。
- Universal Link、custom URL scheme、document provider、Finder/QuickLook extension、share extension、安装器 pkg、helper tool 和授权服务。
- Gatekeeper、notarization、quarantine、代码签名、Sparkle/自研更新器、dylib/framework/rpath 和可写插件目录。

验证以自有开发签名包、测试用户和临时 entitlement 为准；不要修改系统 TCC、关闭 Gatekeeper 或对真实用户发更新。

### 2.14 Linux 专属面

- systemd service/timer、cron、XDG autostart、D-Bus、polkit、desktop file、portal、udev rule、权限组和文件 capability。
- Unix socket、abstract socket、共享目录、`/tmp`/runtime 目录、环境变量、工作目录、`LD_LIBRARY_PATH`/`LD_PRELOAD`、AppImage/Flatpak/Snap 沙箱。
- X11/Wayland、窗口/剪贴板/屏幕捕获、SSH/代理 helper、NetworkManager、打印/扫描和 USB/串口设备服务。
- 包管理器 hook、deb/rpm 安装脚本、仓库 key、自动更新、崩溃收集器和发行版特定 sandbox 逃逸边界。

只用本地 VM/容器和自有服务验证 ACL、D-Bus policy、systemd unit 或 parser 到达性；崩溃或越权候选需单独建立本地回归。

### 2.15 外设、设备和桌面自动化

- USB/HID、串口、蓝牙、摄像头、麦克风、打印机、扫描仪、智能卡、U2F/Passkey、读卡器和虚拟设备驱动。
- 设备发现（mDNS/Bonjour/SSDP/UPnP）、配网、局域网控制、远程协助、屏幕共享、录屏、通知、无障碍/API automation 和锁屏动作。
- 固件/配置导入、设备升级、二维码/NFC/深链、配对 token、设备分享、离线队列和重连/重试状态机。

设备边界要用自有硬件和测试标签；证明调用者、设备归属、签名、nonce 和生命周期校验是否存在，不传播到第三方设备。

### 2.16 本地数据库、同步和离线业务

- SQLite/SQLCipher/Realm/LevelDB/LMDB、迁移脚本、全文索引、查询过滤器、导入导出和备份恢复。
- 离线登录、缓存授权、设备绑定、许可证/订阅、额度、feature flag、receipt、冲突合并、重放队列和多账户切换。
- 本地数据库路径、锁文件、临时 journal、导入 CSV/JSON/XML、日志查询和诊断包是否越过用户/租户边界。

客户端本地显示“已付费/已验证”只能算 UI 线索；必须离线/在线分别检查服务端授权、同步冲突和恢复后的状态。

### 2.17 网络代理、证书和远程控制

- 系统代理/PAC、WPAD、VPN、SOCKS、企业证书、TLS pinning、证书轮换、HTTP/2/3、QUIC、WebRTC、gRPC 和自定义二进制协议。
- 远程桌面、远程协助、反向连接、会话转发、文件传输、端口映射、浏览器自动化、CDP/调试端口和本地 relay。
- 连接失败回退、代理认证、DNS/IPv6、缓存、重试、断线重连和错误上报是否泄露 token、内部地址或本地路径。

先做版本/能力和自有回连验证；不扫描内网、不连接真实生产跳板、不把客户端变成代理跳板。

### 2.18 浏览器扩展深度面

按 `页面 → content script → isolated world → background/service worker → native messaging → 桌面 helper` 分层：

- `externally_connectable`、消息 sender 校验、`web_accessible_resources`、host 权限、下载/代理/剪贴板/屏幕权限。
- 扩展更新 manifest、签名、回滚、同步存储、企业策略、私有扩展仓库和 native host manifest。
- 扩展与网站登录态、OAuth redirect、CSRF token、密码管理器、支付页面和内部管理页面的边界。

扩展只在自有浏览器 profile、测试域名和自有 helper 上验证；不读取或导出真实浏览器密码、Cookie 和企业会话。

### 2.19 诊断、遥测和崩溃链

- 日志级别、诊断包、崩溃转储、Sentry/Crashpad/Breakpad、性能采样、屏幕截图、请求回放和远程配置。
- 日志查看器/导出器是否二次解析模板、路径、URL、正则、脚本或压缩包；错误上报是否携带 token、文件内容、环境变量和本地路径。
- “反馈/工单/远程支持”是否把用户输入交给高权限客服工具、预览器、脚本 worker 或第三方 SaaS。

用唯一 canary 和自有日志验证采集边界；不上传真实凭据、不触发持续崩溃、不让远程支持接管生产设备。

### 2.20 客户端供应链和发布链

- 构建脚本、CI runner、签名服务、制品仓库、镜像/依赖代理、热更新、差分包、CDN 缓存和回滚通道。
- 依赖混淆、私有包命名、插件/模型/语言包、自动下载器、安装前后脚本、代码签名/时间戳和发布权限。
- 更新通道、测试/灰度/内测开关、旧版本兼容、降级保护和多架构包是否绑定产品、用户、版本和签名。

只在自有仓库、测试签名和隔离更新通道验证；证明签名/权限/版本校验缺失后停止，不向生产 CDN 或用户发布。

## 2.21 PC 客户端动作反查表

| 用户动作 | 必查面 |
|---|---|
| 安装、修复、卸载、升级 | 签名、降级、MSI/pkg 脚本、helper、DLL/插件、可写目录、回滚 |
| 登录、切换账号、注销 | Keychain/DPAPI、Cookie、缓存、设备绑定、离线授权、跨用户残留 |
| 导入、预览、打印、转换、分享 | 文件关联、解析器、模板、浏览器自动化、临时目录、异步 worker |
| 扫描、同步、备份、恢复 | 本地数据库、路径/归档、队列、权限、覆盖/链接、服务身份 |
| 连接设备、配网、远程控制 | USB/BLE/串口、mDNS/UPnP、配对 token、WebSocket、helper、生命周期 |
| 打开链接/文件/二维码 | scheme、深链、文件关联、导航白名单、内部路由、OAuth 回调 |
| 安装插件/主题/模型 | 包签名、依赖、安装脚本、动态加载、权限和更新回滚 |
| 开启诊断/反馈/远程支持 | 日志、转储、截图、遥测、远程配置、上传端点和隐私边界 |
| 使用浏览器扩展/PWA | host 权限、消息边界、service worker、native messaging、缓存/同步 |

## 3. PC 客户端测试流程

### Phase 0：资产和夹具

记录产品版本、架构、安装方式、更新渠道、运行账户、服务/端口/IPC、用户数据目录、测试账号、A/B 对象和回滚点。把安装包、解包产物、日志和样本落任务目录，不写框架根。

### Phase 1：静态清单

1. 列文件、签名、版本、依赖和自动启动项。
2. 找 WebView/IPC/协议/插件/更新器/本地服务入口。
3. 找凭据存储、配置、调试开关、动态加载和危险 parser。
4. 对每个 candidate 记录 Source→校验→传播→Sink→执行身份。

### Phase 2：运行时观察

使用自己的账号和测试数据真点主流程：登录、切换账户、导入/导出、分享、预览、更新、插件、同步、备份、诊断、设备控制。网络流量走 capx；apitest 辅助其已支持的 HTTP/WebSocket/gRPC 等协议与文本差分；Named Pipe、COM、XPC、D-Bus 用平台工具和相应测试调用器，不能假设 apitest 能直接调用。浏览器 UI 走 Playwright；原生 UI 按下方工具路由处理。

### Phase 3：边界验证

按“普通用户→高权 helper”“浏览器页面→本地服务”“普通进程→插件/更新目录”“A 账号→B 自有对象”做最小差分。只改一个字段/对象/来源，保留基线、变体、回包、日志和清理证据。

对当前业务命中的 [非 RCE 类别](references/non-rce-findings.md) 分别检查：文件读写、跨账号/租户、登录事务、撤权、身份代理、隐私、XSS/内容注入、同步状态、更新验证、竞态、敏感信息和内存安全。不存在的功能无需盲测；条件不足与实际拒绝分别记状态，不用“没有 RCE”代替整体结论。

### Phase 4：交卷

每个 case 统一 `coverage_status`（pending/testing/tested/blocked/not_applicable）与 `finding_status`（candidate/source-confirmed/reproduced/not_reproduced），二者独立。保存 `surface_id`、`client_type`、`version`/`revision`、`build_config`、`source`、`trust_boundary`、`caller_identity`、`sink`、`probe_kind`、`evidence_refs`（请求/响应/本地日志）、`cleanup_ref`、`blocker`、`recovery_condition`、`next_step`。影响分 `actual_effect`、`conditional_impact`、`validation_level`；缺设备、符号、测试账号或沙箱只阻断对应验证层。

## 4. 工具路由

- 静态文件和文本：`rg`、平台原生签名/依赖/反编译工具；大二进制先解包，不对原始包做全量正则。
- HTTP/WebSocket/TLS：capx 抓取和回放；接口差分、JWT、GraphQL、WebSocket/gRPC 走 apitest。
- Web UI：Playwright 仅用于支持的浏览器/可连接 Web 运行时，不冒充原生桌面自动化。原生 UI 按环境使用 Windows UI Automation、macOS Accessibility、Linux AT-SPI 或手工可复核操作；缺工具只阻断该分支。外部协议验证先记录目标程序及参数，不直接打开未审查链接。
- 本地 IPC：使用测试用户、测试服务和最小消息；记录 ACL、调用者和服务身份，不按名字全杀进程。
- 客户端静态/动态能力不足时记 `tooling-blocked`，不要把“没工具”写成“无漏洞”。

## 5. 技术技巧索引

### 5.1 样本与静态定位

1. 为安装包、更新包、插件包和扩展包保存 SHA-256、版本、架构、签名主体、时间戳和来源。
2. 原始二进制和解包目录分开；PE/ELF/Mach-O 先看签名、imports/exports、rpath、依赖和调试信息。
3. Electron 先解 `app.asar`，查看 `package.json`、preload、main、`BrowserWindow`、IPC channel、协议注册和 updater。
4. .NET 看程序集、反射、P/Invoke、序列化、Named Pipe、WCF/HTTP listener 和 helper；Java 看 JAR、类加载、JMX/RMI、脚本引擎和本地 socket。
5. C/C++/Go/Rust 用 `dumpbin`/`readelf`/`otool`/Ghidra 看动态库、命令调用、插件 ABI、parser 和服务入口；每条线都记录 Source→校验→传播→Sink。

### 5.2 进程、令牌和句柄边界

- Windows 用 ProcMon、Process Explorer、TCPView、Handle、ETW；macOS 用 `lsof`、`fs_usage`、`log stream`；Linux 用 `strace`、`lsof`、`ss`、`journalctl`、eBPF。
- 记录父子进程树、命令行、环境变量、继承句柄/FD、共享内存、全局事件/锁、服务令牌和崩溃转储路径。
- 用普通用户、管理员和第二个自有系统账号比较启动前后、更新前后和注销后的差异；只验证身份、ACL、继承和隔离，不读取别人的内存/凭据。

### 5.3 IPC 长尾和消息 framing

- Windows：全局/会话 Named Object、Window Message、Registered Message、DDE、ALPC/RPC、COM activation/impersonation、共享内存+事件。
- macOS：NSXPC、Mach service、Apple Events、Distributed Notification、Pasteboard；Linux：D-Bus activation、FD passing、abstract Unix socket、portal。
- 先列 endpoint、owner、ACL、调用者、消息 framing、版本、nonce 和重放规则；再用只读版本/健康/固定标记消息做一变量差分。
- 断线、重连、超时、并发和跨用户连接单独记录；竞态只在自有临时目录和测试服务中复现。

### 5.4 路径、链接和临时文件

- Windows 检查 junction/reparse、UNC/device namespace、ADS、短文件名、大小写和 Unicode；macOS/Linux 检查 symlink、bookmark、`/proc/self/fd`、runtime 目录和大小写差异。
- 在自有临时 root 里对 open/解压/日志/导出/更新做 canonicalization、双重编码、分隔符、TOCTOU 和清理差分。
- 只使用自有文件和目录，证明规范化/权限/清理错误即停止，不替换系统路径。

### 5.5 认证代理和配置优先级

- OIDC/SAML/PKCE loopback、device code、浏览器 SSO、token broker、mTLS、Passkey/WebAuthn、企业代理登录、跨账号切换和注销清理。
- GPO/MDM、plist、registry、JSON/YAML、环境变量、命令行开关、远程配置和导入导出建立“默认→用户→管理员→远程”优先级表。
- 用两套自有账号/测试租户验证 state、nonce、issuer、redirect、设备绑定和低权配置是否影响高权动作；loopback 只接测试 canary。

### 5.6 沙箱、虚拟化和能力代理

- Windows AppContainer/WDAG/WSL/WSLg；macOS App Sandbox/Hardened Runtime/TCC/entitlements；Linux Flatpak/Snap/portal/capability/容器。
- 建 capability→broker→资源矩阵，检查 host object、portal action、共享目录、helper 和跨用户资源。
- 只读/写固定 canary 和能力列表，不修改系统安全策略，不做真实沙箱逃逸。

### 5.7 解析器和本地 harness

- 为 PDF/Office/OLE、图片/字体/音视频、字幕、二维码/OCR、模型/PCAP/日志、XML/YAML/manifest、压缩包和自定义二进制准备最小 seed corpus。
- 每次只处理一个样本，设置硬超时、内存/输出上限和隔离目录；有 ASAN/UBSAN 或本地调试构建时保存栈、模块、输入哈希和版本。
- 结构化 mutation、差分解析器和 schema-aware fuzz 只在自有构建/样本执行；单纯崩溃标记 memory-safety candidate，不写成 RCE。

### 5.8 远程支持、扩展和发布回归

- 远程协助/桌面自动化/localhost relay/CDP/DevTools/屏幕/剪贴板/文件传输：检查能力列表、会话 token、批准状态、过期、重连和跨用户边界。
- 扩展按“页面→content→background/service worker→native helper”记录 sender/origin/host/账户/对象差分；PWA 检查 service worker、Cache、IndexedDB、Push 和注销清理。
- 用 golden image 和快照做新旧版本、断网、中断、降权、多用户、回滚、签名撤销和卸载迁移矩阵；统一收集 Procmon/ETW/DTrace/eBPF/capx 时间线和 SHA-256 证据。

同一 case 在各路线沿用上述字段与 ID；旧 `surface`/`boundary` 可映射到 `surface_id`/`trust_boundary`，旧 `request_ref`/`response_ref`/`local_log_ref` 合并为 `evidence_refs`。`status` 不再同时表示覆盖与发现，恢复时只重开未完成分支。历史字段兼容映射：`blocked_reason`→`blocker`、`resume_when`→`recovery_condition`、`next_action`→`next_step`、`validation_layer`→`validation_level`、`proven_impact`→`actual_effect`；现行写入沿用框架 canonical 字段，不另设合同。
