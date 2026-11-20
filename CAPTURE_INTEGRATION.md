# LANSU 原生采集集成

范围：内置 packet-capture/capx 核心与 LANSU 原生工作台；保留原专用控制台兼容入口。
实例管理器、独立 Wails 桌面宿主和 packet-capture 外部工作流辅助目录已撤出项目。
构建产物 dist/lansu-capx.exe 为待切换版本，原 dist/lansu.exe 未替换，不自动启动生产服务。
该构建的 go version -m 显示 lansu/captureengine => ./capture/engine，不包含管理器模块。

## 源码与实际调用

来源：F:/111/cursor/agent_ai/agent_ai/packet-capture/capx。
核心源码：capture/engine；本地模块名 lansu/captureengine。
主 go.mod 使用 replace lansu/captureengine => ./capture/engine。

LANSU → traffic.CaptureService → capture.Service → embed.NewEmbedded → Capx daemon/proxy/store/API。
完整控制台挂载在 /capture/，由 LANSU 登录与同源检查保护。
内部 Capx token 保存在服务端，完整 REST/SSE 接口在同一进程调用，不另启 captured.exe。
原目录路径只用于来源记录，运行不依赖原工作区存在。

## 已适配

- 完整 Capx HTTP/HTTPS、HTTP2/3、WebSocket、规则、重放、分析、编解码、Lua、事件等控制台。
- PCAP、进程 Hook/内存、Android/iOS、手机 VPN、微信窗口/小程序、DNSLog、导入导出等核心源码/API。
- 原 traffic_search/get/blob、凭据分析、漏洞证据与任务归档使用 LANSU 原有接口。
- 事务同步直接交付完整记录，不依赖可能丢通知的 SSE 订阅。
- 二进制原始正文、重复请求/响应头、稳定来源 ID、幂等导入与崩溃后历史补录。
- 截断标记保留至归档恢复；不完整正文拒绝作为完整证据绑定。
- 全部 Capx 路由工具接原生 Agent Tool，默认不绑定 Agent，配置后按需发现。
- 主动操作受工作台开关约束；Agent 不能自行修改主动策略或关闭运行时。
- 设备截图作为原生视觉消息交给支持视觉的模型，并保留坐标说明。
- CA、token、DNSLog 和状态目录隔离到 LANSU 数据目录。
- 已移除 go-mitmproxy 执行依赖；旧流量及独立证据快照继续可读。

默认采集库与任务流量副本分别持久化。工作台清理不删除已入任务索引和已绑定的独立证据，
相应副本按 LANSU 原有入口管理。

## 环境与验证边界

Windows 原生构建使用 embedui,pcap,windivert 和 CGO_ENABLED=0；PCAP 直接调用 Npcap ABI。
交付版本已编入 PCAP 与 WinDivert 后端，WinDivert 运行库、许可和来源附在 dist/runtime/windivert。
Npcap/libpcap、Frida、ADB/WDA 仍需要可用运行时、权限和设备授权；NFQueue/Rust FFI 为可选构建。
没有复制个人抓包、个人配置、配对身份、签名密钥或驱动安装程序；不自动安装驱动或提权。

已通过本地 HTTP/二进制证据交接、平台登录/跨域检查、内部 token 隔离、多模态截图、
截断归档恢复、原有业务回归与相关竞态测试。
浏览器验证了完整功能导航及编解码页面。没有创建应用账号或使用现用数据库。
真实 Frida 与授权 Android 本地 HTTP 页面已验证，具体范围见文末；不等于所有设备和 App 均实测。

原始源码清单：capture/engine/SOURCE_MANIFEST.json。
许可与来源：capture/UPSTREAM_NOTICES.md、capture/engine/licenses/。
迁移前备份：D:/Temp/baisha/lansu-before-capx-integration-20261109.zip。


## 任务、设备与操作联动（2026-11-10）

入口：/function/capture/ 的原生「采集工作空间」。页面已替换 iframe，分为八个功能组，
提供 schema 参数表单、表格/结构化结果、设备截图和文件下载；复杂能力仍以参数表单操作，
并未为每个专用编辑器重写独立拖拽界面。旧专用控制台在 /capture/ 保留兼容。

1. 选择已有任务和平台，建立独立的本机代理通道。设备/App 名称属于操作者声明；
   HTTP 归属依据是服务端监听通道，不能从请求头伪造。每个进程最多 16 个活动通道。
2. Android 的设备字段填写明确的 ADB serial；点击「通过 ADB 连接本通道」后复用
   Capx 的代理备份、USB reverse 和可选 CA 推送。需要主动操作开关及设备授权。
   停止通道先恢复本次拥有的代理与 reverse；恢复失败保留通道，允许重试。
   不覆盖其他工具后来修改的代理，不删除其他工具原有的转发。
3. 浏览器可使用通道地址；微信可为明确 PID 建立独立透明入口及 Frida 重定向，
   iOS 可按任务创建独立 WireGuard 网关和 WDA 控制器，端点租约阻止其他任务串用。
   手机仍需授权 WDA、导入 VPN、安装证书并确认信任；不会自动操作个人微信主号。
   旧共享入口历史请求保留人工归属，不凭时间/IP 自动猜任务或宣称 App 身份已验证。
4. 操作开始与结束会产生带工具调用 ID 的记录。精确时间窗口只产生 candidate，
   人工选取同一通道的完整 HTTP 后才标记 operator_confirmed；不自动确认漏洞。
5. Hook 保存原生连接 ID、方向、字节偏移、函数、长度、SHA256 和截断状态。
   连续分片支持 HTTP/1 多消息和 HTTP/2 HEADERS/CONTINUATION/HPACK/DATA 多路流重组。
   自动重组沿用原始观察时间，不把历史数据的重建时间算作本次设备操作。
   单事件 256 KiB，流重组每方向 16 MiB，帧/头部预算受限；超限、缺片、重叠、
   升级、没有可信关闭事件的 EOF 定界等情况保留原始记录，不冒充完整 HTTP。
6. Agent 通过 capture_devices、capture_prepare、capture_device_start、capture_device_step、
   capture_device_stop 串联选择设备、准备通道、采集、操作和收集候选；capture_stream_reassemble
   重组原始流。capture_task_bindings / capture_task_records / capture_task_exchange / capture_task_hook
   按可信任务上下文读取元数据及原始字节，capture_action_begin / capture_action_finish 保留手动记账。
   其他任务和平台对话不能越权；归属修改与最终证据确认由操作者完成。
7. 任务归档包含 HTTP、原始 Hook、通道声明、设备配置、操作记录和关联，使用同一个写锁
   生成一致快照，并以 NDJSON 流式保存原始账本；不混入其他任务已绑定的同 host 流量。
   冻结任务后不接受归属修改，晚到回调保留为未归属。恢复校验 task_id、归属及原文校验和，
   失败回滚、重复恢复幂等，不重新打开旧地址。独立漏洞证据继续保存原文和来源。
8. 服务重启后旧监听地址失效，活动通道/操作标为 interrupted，需重新建立；
   正常关闭回收监听与 CONNECT 连接；Android 路由变更前写持久恢复日志，异常后可恢复本次
   拥有的代理和 reverse，离线失败保留日志允许重试，不覆盖其他工具替换的设置。
   恢复不会复用旧随机端口或跨主机恢复私钥、原代理凭据和驱动安装状态。

相关实现：traffic/linkage.go、traffic/hook_http.go、server/capture_linkage.go、
server/capture_tools.go、web/src/components/capture-linkage.tsx。

验证使用独立流量库与专用 PostgreSQL 56432 测试库，不切换生产版本；授权 Android 测试改动已恢复。
本地 HTTP/HTTPS/HTTP2、跨任务与伪造头、候选确认、二进制 Hook、无效报文拒绝、
重启状态、归档来源与证据冻结、模拟 ADB 按端口恢复已纳入自动化验证。
真实微信、iPhone/WDA、手机 HTTPS 信任、证书固定与内核驱动实际捕获仍未逐项实机验证。


## 本轮验证与启动

- 完整 Go 业务回归通过；并发写入修复后，再次通过 server/evidence/traffic/capture
  的 PostgreSQL 隔离回归及 capture/traffic 竞态测试。
- 32 路 HTTP 与操作账本并发写入，32 条 HTTP 均完整索引。账本写入与流量写入共用锁，
  避免 SQLite 延迟事务升级发生 SQLITE_BUSY 后漏写请求。
- 浏览器隔离预览实际显示同一请求同时出现在 Capx 控制台与任务通道，人工确认后显示“已核对”。
- 新版以 CGO_ENABLED=0 和 embedui,pcap,windivert 构建；scripts/build-capture.ps1 可重现。
- -capture-probe 使用临时状态，不打开应用数据库、不启动采集；本机 Npcap 配为仅管理员可用，
  普通权限探测返回明确权限限制。start-capx-admin.bat 供使用者确认管理员启动，不自动提权。
- 真实 Frida 在一次性 Python TLS 客户端中验证附加、延迟加载和停止后继续请求。
  修复 UTF-8/中文解释器路径探测；keylog 改为观察应用自有回调，避免卸载后残留回调崩溃。
- WinDivert 使用官方 2.2 的 80 字节、8 字节对齐地址结构，接收/回注失败进入明确错误状态。
- 2026-11-10 经用户允许，在 MI 8 Lite 上验证本地 HTTP 页面经过 USB reverse、专属代理进入
  LANSU 索引与完整证据；仅本地测试源可进入采集，并剔除 Cookie/Authorization。
  测试结束核对原代理和转发恢复，未安装手机 CA，未操作微信或其他现用进程。
- start-capx.bat 显式选择该待切换程序，沿用项目 data/config 与 127.0.0.1:18790；
  已有服务监听时沿用启动脚本的保护逻辑，不杀进程、不覆盖旧程序。
  本轮只验证启动脚本语法，没有执行该生产启动入口。
- 旧服务日志显示 2026-11-10 07:36:27 正常关闭；本轮检查时 18790 未监听。
  未自动启动或替换现用版本，继续遵守之前“先不重启”的选择。

验证日志位于 D:/Temp/baisha/artex-integration-runtime/lansu-linkage-*.log；
本轮日志 D:/Temp/baisha/artex-integration-runtime/lansu-capture-complete-*.log、
D:/Temp/baisha/lansu-capture-native-*.log、D:/Temp/baisha/lansu-frida-owned-fixture.log、
D:/Temp/baisha/lansu-android-authorized-fixture.log。

原生接口参考：https://npcap.com/guide/wpcap/pcap.html、
https://github.com/basil00/WinDivert/blob/v2.2.2/include/windivert.h、
https://github.com/basil00/WinDivert/releases/tag/v2.2.2、https://frida.re/docs/javascript-api/。

## 2026-11-11：开启采集但没有流量的运行时修复

Windows 启动器传入 `-proxy=""` 时，旧逻辑只保存 `traffic_capture=true`，没有启动记录代理；
界面显示开启，但 Agent 得到空代理地址。另一个本机出口转发端口不写入 Capx 或流量索引。
现在开启采集会同步确认监听就绪；空地址分配独立的回环端口，重启时恢复已保存的采集开关。
端口启动失败会返回错误，不保存一个虚假的开启状态。

采集工具现在优先读取 Agent 原生 `RunInfo.TaskID`，并兼容旧的录制上下文。
此前真实 worker 调用 `capture_prepare`、`capture_task_bindings` 会错误地提示缺少当前任务；
只在测试中手工设置旧上下文无法覆盖这个问题。模型传入的 `task_id` 仍不能改变通道归属。

新增 `capture_status`，向 Agent 返回开关、实际监听、代理地址和已保存的请求数。
代码固定注入目标与执行平台的边界提示，以及 Auto 的监督职责；`add_task_hint` 仍是下轮规划提示，
不能当作已实时纠偏。此提示不等同于操作系统沙箱。

回归覆盖空地址启动、并发重复开启、本地 HTTP 入库、重启恢复、监听失败、原生任务上下文及跨任务拒绝。
验证使用独立 PostgreSQL 测试库；现用服务另通过本机诊断请求验证 Capx 历史库和平台流量索引均落库。
修复后只能记录后续经过记录代理的交互，无法补回此前从未采集的目标请求。

本机运行配置中 APITest、assetx、cehui 的 Python 仍指向已不存在的 `X-bai` 目录，
已校正到实际存在的 `LANSU/data/runtime/recon/venv/Scripts/python.exe`，原配置保存在相邻备份文件中。
只读握手验证恢复 APITest 59 个、assetx 11 个、cehui 13 个工具，未执行目标搜索。
网卡 PCAP 另受本机 Npcap 仅管理员配置限制；现用 LANSU 为普通权限进程，HTTP 代理采集不依赖此权限。

专项回归通过，`traffic`、`capture`、`agent` 包完整回归通过。
Windows 上完整 `server` 回归仍存在 Python3 shim、证据目录 `Sync` 拒绝访问、测试替换流量库未关闭原句柄的失败；
这些不在本次采集启动与任务上下文修复的改动范围内，完整回归不能标为通过。
待切换构建为 `dist/lansu-worker-capture-fix-20261111.exe`；现用进程仅通过原生接口恢复了记录代理，尚未替换程序。
