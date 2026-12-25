> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# capx 抓包 · MCP 读取与 REST 能力索引

读已有流量：先核本连接工具和项目/账号实例，优先已加载的列表/详情（本副本是 Playwright 的 `browser_capture_requests` / `browser_capture_request`）。`source` 原样带 instanceId/generation/id。读取不启动后台、不重放、不跨项目。正文截断、调用状态、空响应都不等于已读正文。项目 capx 已启用时，运行时会拒绝把 `browser_network_requests` / `browser_network_request` 当作主读取入口；先完成一次 capx 详情读取，原生 `response-body` 才能补充 capx 缺失的正文。19101/18090 只是旧 wrapper 示例。`include_body`、`body_part`、`browser_capture_recover` 的完整语义以 [浏览器规则](../../rules/playwright-browser-mcp.md) 和当前安装版 schema 为准。

按任务加载对应说明：

- 自研 WMPF 小程序宿主（无官方微信客户端、无 Windows Sandbox，依赖同目录 `capx-wxshim.exe`）、本地小程序缓存扫描/读取与公众号独立 Chromium 壳：读 [自研小程序宿主与公众号壳](references/isolated-wechat.md)，使用 `/api/wxdesk/*`、`/api/wxhost/*`、`/api/ilink/*`、`/api/mp/*`。
- Android / iOS 移动端抓包（ADB / Wi-Fi LAN 代理 / VPN / iOS 准备）与界面操作：读 [移动端 App 操作与抓包](references/android-app.md)，使用 `/api/mobile/*` 与 `/api/proxy/lan*`。
- 宿主已运行微信的小程序 DevTools 强开、网络捕获、结构化元素操作和 `.wxapkg` 解包：使用 §9 的 `/api/wxhook/*` 与 `/api/wxapkg/*`。

编辑本技能文档不启动抓包、注入或重放。何时准备被动抓包认 [抓包时机](../website-analysis/references/capture-timing.md)。

**下方端点索引已对齐 2026-11-24 版 `captured.exe`（297 路由）**；实际调用前仍以本机运行实例的 `/health`、`/api/policy` 与响应核验为准。⭐ = 日常高频线索。

## 0. 前置：核项目实例与当前可用工具

先 `browser_capture_status` 核对本连接的项目/账号实例。已有记录先读摘要再读相关详情，不为看历史重发业务请求。筛关联、恢复和代理失败的处理认浏览器规则，这里不另写一套。

capx 后端为本项目自带的 `<框架根>/bin/captured.exe`（伴生 `bin/capx-mcp.exe`、`bin/capx-wxshim.exe`，均为 2026-11-24 最新版）。直接运行 wrapper 就会**自动优先使用 `<框架根>/bin/captured.exe`**（仅当显式设置 `CAPX_CAPTURED_EXE` / `CAPX_HOME` 时覆盖），**严禁去 `%LOCALAPPDATA%\capx\isolated-wechat\assets\` 翻找并启动旧版 `capx-captured*.exe`**：

```powershell
$env:CAPX_SELFTEST = '1'
$env:CAPX_SLOT = '1'
$env:CAPX_INSTANCE_ID = 'claude-capx'
node '<框架根>/bin/capture/cloak-capx.mjs'
```

从输出读取本次 `api`、`proxy`、`state` 和实例归属；slot 1 的端口只是默认例子，所有后续 REST 请求、浏览器代理和 token 都使用这次输出。首次核验按当前动作分层：先记录 API health/服务身份与鉴权结果；需要代理抓包时，再核 `/api/proxy/status`、对应实例代理及实际流量关联 canary，已有正常自有请求可复用。读取已有事务不额外制造新流量。监听端口或 `SELFTEST OK` 本身不替代端到端抓包证据；当前 wrapper `SELFTEST OK` 验证 health 身份/配置实例、`/api/policy` 鉴权及代理 running/地址；不证明实际流量或 MCP/hook 全链。`CAPX_CHECK_ONLY=1` 只读检查且不启动后端，未设置时保留按需启动。token 缺失失败，不凭端口监听成功。

```powershell
$captureStateDir = '<本次输出的state>'
$captureApiOrigin = '<本次输出的api>'
$captureToken = (Get-Content -Raw -LiteralPath (Join-Path $captureStateDir 'token')).Trim()
if (-not $captureToken) { throw 'Missing current-instance token' }
# 不打印token；$captureHeaders仅供本机REST请求。
$captureHeaders = @{ Authorization = "Bearer $captureToken" }
Invoke-RestMethod -Uri "$captureApiOrigin/health" -Headers $captureHeaders
Invoke-RestMethod -Uri "$captureApiOrigin/api/proxy/status" -Headers $captureHeaders
```

读取已有 body/history 时核对当前实例、鉴权和事务来源即可，不为读取已有证据额外发送 canary。需要验证新流量是否确实经过本实例代理、或调查抓包链路缺口时，才用正常自有 canary 核对权限与流量路径。后端版本的 token 长度、缺/错 token 状态码或返回结构应实际核验，不能由“空数组”推出没有流量，亦不能规定所有版本固定 48 字符。仪表盘使用本次 API origin。多槽不共享 token；清理只处理本次创建的拦截项/hook/代理设置，保留原系统代理和其它会话状态。

单纯读取截图或测试页面时，完成实例身份、鉴权、目标环境核验即可；只有任务需要验证抓包链路时才做流量 canary。隔离微信入口先读取其 `runtime.json` 并复用已运行实例，不能为套用 wrapper 示例另开一套后台。具体读取方式见隔离微信参考。

---

## 1. 流量读取与分析 ⭐（GET 为主，最常用）

看/筛/导出已抓到的 HTTP、WebSocket、连接流、站点地图，跑被动扫描与敏感信息提取。

- ⭐ `GET /api/http` — HTTP/HTTPS 历史列表。query：`scheme`(http|https)、`host`、`method`、`status`、`mime`、`q`(全文)、`in_scope`、`limit`。
- ⭐ `GET /api/http/{id}` — 单条完整详情，含解密后的 `req_raw`/`resp_raw`（分析请求响应看这两个）。
- `POST /api/http/{id}/decrypt` — 对单条 HTTP 事务按指定/已配置参数执行正文解密尝试。
- ⭐ `GET /api/http/{id}/curl` — 把单条转成可复现的 `curl` 命令行。
- `GET /api/http/export` — 导出为 HAR 1.2（同 `/api/http` 的 filter 参数）。
- `GET /api/export/pcap` — 导出保留的原始包为 libpcap(.pcap)/pcapng。query：`capture`(限某抓包id，空=全部)、`format`(pcap|pcapng)。`-o dump.pcap`。
- `GET /api/flows` — 连接级 flows 列表。query：`limit`。
- `GET /api/ws` — WebSocket 帧列表。query：`url`、`dir`(send|recv)、`opcode`(text|binary)、`q`。
- `GET /api/ws/page` / `GET /api/ws/detail/{id}` — WebSocket 分页摘要列表与单帧完整详情。
- `GET /api/sitemap` — 按 host→路径聚合的站点地图（Burp Target 树）。
- `GET /api/packets` — L3/L4 原始包。query：`capture_id`、`flow_id`、`limit`；`raw_hex`。
- `GET /api/collect` — 按类别频率排名的采集项（参数/值/cookie/路径…）。query：`max`。
- `GET /api/collect/wordlist` — 导出某类为换行分隔字典。query：`type`(param|value|cookie|path|file|fullpath|endpoint)。
- `GET /api/correlate` — 跨层会话时间线（flow/http/ws/hook 关联，M7）。
- `GET /api/scan/passive` — 对历史跑被动扫描器，按事务分组返回发现 + 严重度统计（同 `/api/http` filter）。
- `GET /api/scan/passive/{id}` — 单条事务的被动扫描结果。
- `GET /api/hae` — HaE 规则集加载状态。
- `GET /api/hae/rules` — 已加载的 HaE 规则元数据。
- `POST /api/hae/rules` — 上传 HaE Rules.yml（raw text/plain 或 `{"yaml":"..."}`）。body：`yaml`。
- `GET /api/hae/scan` — 对历史应用 HaE 规则集，返回每事务高亮（敏感信息提取）。
- `GET /api/hae/tx/{id}` — 对单条事务应用 HaE（详情页 MarkInfo 标签的后端）。

## 2. 作用域 · 改包 · 重放 · 拦截 ⭐

改包重放、拦截、透明代理和主动 WS 注入按当前本实例策略核实（见 §末）；不由 HTTP 方法或旧手册预设可调用性。业务是否写入仍由实际请求效果判断。

- ⭐ `GET /api/scope` / `POST /api/scope` — 读/设作用域。set body：`host`、`scheme`、`include/exclude`、`follow`、`raw`、`client_cert`、`client_key`。
- ⭐ `POST /api/repeater/send` — 改包重放（Repeater）。body：`host`、`raw`(完整请求报文)、`scheme`(默认https)、`follow`、`client_cert`/`client_key`。流程：`GET /api/http/{id}` 拿 `req_raw` → 改 → 发。
- ⭐ `POST /api/intruder/run` — 批量 fuzz（Intruder）。body：`host`、`template`(raw 请求，`§标记§`占位)、`payload_sets`(`[[...]]` 每占位一组)、`mode`、`scheme`、`grep_match`/`grep_extract`、`concurrency`、`delay_ms`、`follow`。
- `POST /api/intruder/export` — 把已有 Intruder 结果渲染成 CSV 下载（不重跑攻击）。
- `POST /api/turbo/run` — Turbo-Intruder 式高并发 / 末字节同步竞态 "gate"（打条件竞争）。
- `POST /api/inline/send` — 内联发包。
- `POST /api/inline/start` / `POST /api/inline/stop` / `GET /api/inline/status` — 内联抓改启停/状态。stop body：`packet`、`outbound`。
- `GET /api/inline/rules` / `POST /api/inline/rules` / `DELETE /api/inline/rules/{id}` — 内联规则增删查。
- `GET /api/rules` / `POST /api/rules` / `DELETE /api/rules/{id}` — 内联 Match&Replace 规则（HTTP）。
- `GET /api/wsrules` / `POST /api/wsrules` / `DELETE /api/wsrules/{id}` — WebSocket Match&Replace 规则。
- `POST /api/proxy/intercept` — 开/关拦截。
- `GET /api/proxy/intercept/queue` — 当前挂起的拦截项。
- `POST /api/proxy/intercept/decide` — 放行/丢弃/改后放行。body：`id`、`raw`、`drop`。
- `GET /api/proxy/intercept/rules` / `POST /api/proxy/intercept/rules` — 细粒度拦截条件（有序）。
- `GET /api/proxy/ws/conns` — 可重放的在线 WS 连接。
- `POST /api/proxy/ws/replay` — 向在线 WS 连接注入（可改）帧【主动】。body：`conn_id`、`data`、`dir`、`opcode`。

## 3. 编解码

- `POST /api/decode/protobuf` — 解 protobuf 消息。
- `POST /api/decode/grpc` — 解 gRPC 长度前缀 protobuf 帧。
- `POST /api/decode/quic` — 解 QUIC v1 包（Initial 无需密钥；握手/1-RTT 用 capx keylog 或 inline 密钥）。body：`hex`/`b64`、`dcid_len`、`keylog`、`client_random`、`largest_pn`。
- `POST /api/decode/packet` — 解原始帧（以太网/裸 IP）为分层树。
- `POST /api/crypto/codec` — 编解码（base64/hex/url… 转换）。
- `POST /api/crypto/digest` — 摘要/HMAC。body：`algorithm`、`input`、`input_enc`、`key`、`key_enc`。

## 4. 代理与 L3/L4 抓包控制

- ⭐ `GET /api/proxy/status` — MITM 代理是否在跑、监听地址（返回 `addr`/`running`/`http3`…）。
- `POST /api/proxy/start` / `POST /api/proxy/stop` — 启停 MITM 代理。
- `GET /api/proxy/upstream` / `POST /api/proxy/upstream` — 查询/设置 MITM 上游代理。
- `GET /api/proxy/lan` / `POST /api/proxy/lan/start` / `POST /api/proxy/lan/stop` — 局域网 Wi-Fi 代理状态与启停（供手机直连）。
- `POST /api/proxy/body-capture` — 设历史 body 抓取上限（0=1MiB，max 16MiB）。
- `POST /api/proxy/http2` — 开/关上游 HTTP/2 协商。body：`enabled`。
- `GET /api/proxy/transparent` — 透明（inline）拦截监听状态。
- `POST /api/proxy/transparent/start` / `POST /api/proxy/transparent/stop` — 启停透明拦截【主动】。
- `GET /api/proxy/ca` / `GET /capx-ca.pem` — 下载 PEM 根证书。
- `GET /api/captures` — 列 L3/L4 抓包会话。
- `POST /api/captures` — 启动网卡抓包。body：`iface`、`filter`(BPF)、`mode`、`max_raw`。
- `POST /api/captures/{id}/stop` — 停止某抓包。
- `GET /api/ifaces` — 列网卡（供选 iface）。
- `GET /api/spoof/arp` — ARP 欺骗状态。
- `POST /api/spoof/arp/start` — 启动 ARP 欺骗【主动】。body：`iface`、`target`、`gateway`。
- `POST /api/spoof/arp/stop` — 停止 ARP 欺骗。

## 5. 环境准备 · 抓包浏览器 · 证书

- `GET /api/setup` — 一键准备状态。
- `POST /api/setup/prepare` — 一键准备（装证书+关 HTTP/3+开系统代理+重启浏览器，分 stage）。body：`stage`、`enabled`。
- `POST /api/setup/browser` — 另开系统 Chrome 走本槽代理抓包。body：`{"url":"https://目标/"}`。已有 Playwright 浏览器且实际配置为本槽代理时，可复用该浏览器；先核实端口和代理，不固定假定为 9222。
- `POST /api/setup/browsers/restart` — 重启浏览器套一键准备。body：`url`、`addr`、`system_proxy`、`restart_browsers`。
- `POST /api/setup/ca/install` / `POST /api/setup/ca/uninstall` — 装/卸 capx 根证书到系统信任库。
- `POST /api/setup/http3/off` — 关目标站 HTTP/3（逼降级到可 MITM 的 h2/h1）。body：`url`、`addr`。
- `POST /api/setup/sysproxy/on` / `POST /api/setup/sysproxy/off` — 开/关系统代理。

### 移动端 App 抓包与界面操作（Android / iOS / VPN）

新版 `/api/mobile/*` 支持 Android（ADB）、iOS（`/api/mobile/ios/*`）、移动端 VPN 抓包（`/api/mobile/vpn/*`）以及局域网 Wi-Fi 代理（`/api/proxy/lan*`）；多设备操作通过 `?serial=` 与 `?platform=android|ios` 绑定目标。完整端点、代理/CA/VPN 准备与限制见 [移动端参考](references/android-app.md)。`wired=true` 仅表示路由就绪，不代表 HTTPS 已解密。

## 6. 带外检测（DNSLog / OOB）

本机 Capx 默认 DNSLog 平台为 `https://codexmercury.com`，使用已保存的 `X-API-Key`。先核当前实例 `/api/dnslog/status` 的 `configured/api_key_set/reachable/use_defaults`；不用重新生成平台 Key，也不把完整密钥放进命令、聊天或报告。新版默认配置位于当前用户 `~/.capx/dnslog-defaults.json`，Windows 用 DPAPI 保存密钥。不同实例只共享连接默认，payload 历史仍按实例保存；显式实例配置可覆盖。

- `GET /api/dnslog/logs` — 分页读 DNS 日志；query `page` 默认1、`page_size` 默认20（最大100）、`subdomain` 可选。当前平台实际返回 `data`、`total`、`page`、`page_size`、`has_more`。查询只读，不清空平台日志。对应 MCP 工具为 `capx_dnslog_logs`，是否已加载仍以当前客户端实际列表为准。
- `POST /api/dnslog/config` 额外支持 `set_default:true` 设置当前用户所有新实例默认；不填 `api_key` 且地址相同时保留已存密钥。

- `GET /api/dnslog/status` — DNSLog OOB 客户端配置与平台可达性。
- `POST /api/dnslog/config` — 设 DNSLog 平台 base URL + API key。body：`base_url`、`api_key`。
- `GET /api/dnslog/payloads` — 列已跟踪的 OOB 子域及命中态。
- `POST /api/dnslog/payloads` — 申请一个新唯一子域。
- `DELETE /api/dnslog/payloads/{subdomain}` — 本地停止跟踪某 payload。
- `GET /api/dnslog/check` — 查某子域是否收到 DNS/HTTP 回连。query：`subdomain`、`protocol`、`since`、`limit`。
- `POST /api/dnslog/poll` — 轮询所有 payload 一次，返回刷新列表。
- `GET /api/oob/status` / `POST /api/oob/start` / `POST /api/oob/stop` — 内置 OOB 监听器状态/启停。
- `POST /api/oob/payload` — 生成 OOB payload。
- `GET /api/oob/hits` — OOB 命中。query：`token`。

## 7. 内存扫描（mem，CE 式，50 端点）

有状态：先 `open` 拿 `sid`，之后所有 `/api/mem/{sid}/*` 带该 sid。典型链：`open → first → (改目标值) → next → results → addrlist/freeze/patch`。写类（write/patch/assemble/alloc/freeze）需 `-allow-active`。

**会话/进程**
- `POST /api/mem/open` — 附加进程开内存会话，返回 `sid`。body：`pid`。
- `POST /api/mem/{sid}/close` — 关会话。
- `POST /api/mem/{sid}/reattach` — 重新附加。body：`name`。
- `GET /api/mem/processes` — 列进程（pid/name/user/cmdline）供选。

**扫描**
- `POST /api/mem/{sid}/first` — 首次扫描。
- `POST /api/mem/{sid}/next` — 在上次结果上缩小。
- `POST /api/mem/{sid}/allfirst` — 所有数值类型一次扫（CE"所有类型"）。body：`value`、`max`、`writable_only`。
- `POST /api/mem/{sid}/string` — 扫精确字符串。body：`text`、`utf16`。
- `POST /api/mem/{sid}/aob` — 扫字节特征(AOB)。body：`pattern`。
- `POST /api/mem/{sid}/binscan` — 扫二进制位模式（`1011?01`，?=通配位）。body：`pattern`、`kind`、`byte_aligned`、`writable_only`、`max`。
- `POST /api/mem/{sid}/groupscan` — 组扫描：连续排布的多值。body：`items`、`value`、`type`、`alignment`、`any`、`kind`、`max`。
- `POST /api/mem/{sid}/snapshot` — 未知初值基线快照（之后用 next+delta 缩小）。
- `POST /api/mem/{sid}/savefirst` — 存当前命中为"首次"基线（供"与首次比较"）。
- `POST /api/mem/{sid}/undo` — 撤销上次扫描（CE Undo）。
- `POST /api/mem/{sid}/opts` — 扫描选项：`align`、`range_lo`/`range_hi`、`writable_only`、`kind`。
- `POST /api/mem/{sid}/round` — 浮点比较模式：`mode`(0 精确/1 舍入/2 截断)。

**结果**
- `GET /api/mem/{sid}/results` — 当前命中。query：`max`、`type`、`modules`。
- `GET /api/mem/{sid}/history` — 该会话扫描日志。

**读/写内存**（write 类【主动】）
- `GET /api/mem/{sid}/view` — 读内存窗口给 hex 视图。query：`addr`、`len`(≤64KiB)。
- `POST /api/mem/{sid}/write` — 写值【主动】。body：`addr`、`type`(值类型)、`value`。
- `POST /api/mem/{sid}/patch` — 写原始字节 / NOP / 还原。body：`addr`、`bytes`、`nop`、`revert`。
- `POST /api/mem/{sid}/assemble` — 汇编 lines 到 `at`，`write=true` 同时写入。body：`at`、`lines`、`write`。
- `POST /api/mem/{sid}/alloc` — 在目标进程分配内存（code cave）。body：`size`、`exec`、`near`。仅 Windows。
- `POST /api/mem/{sid}/dissect` — 逐偏移多类型解码。body：`addr`、`len`、`step`。

**地址列表 / 作弊表**
- `GET /api/mem/addrlist` — 列保存的地址（`?sid=` 带实时值+冻结态）。
- `POST /api/mem/addrlist` — 增/改条目。body：`addr`(静态hex) 或 `expr`(CE 指针表达式)、`desc`、`type`、`id`。
- `DELETE /api/mem/addrlist/{id}` — 删条目。
- `POST /api/mem/addrlist/{id}/freeze` — 冻结该条目。body：`sid`、`value`、`mode`。
- `POST /api/mem/addrlist/{id}/unfreeze` — 解冻。body：`sid`。
- `GET /api/mem/table/export` — 导出作弊表 JSON（`?sid=` 含冻结态）。
- `POST /api/mem/table/import` — 导入作弊表。body：`table`/`entries`、`replace`、`sid`。

**冻结（会话级）**
- `POST /api/mem/{sid}/freeze` — 冻结地址。
- `POST /api/mem/{sid}/unfreeze` — 解冻。body：`addr`。
- `GET /api/mem/{sid}/freezes` — 列当前冻结。

**指针扫描**
- `POST /api/mem/{sid}/ptrscan` — 指针扫描找稳定 静态基址+多级偏移 路径。body：`target`、`max_level`(默认3)、`max_offset`(默认0x400)。
- `GET /api/mem/{sid}/ptrpaths` — 上次扫描的指针路径（重解析实时值）。query：`max`。
- `POST /api/mem/{sid}/ptrfilter` — 保留仍解析到 target 的路径（CE 指针 rescan）。body：`target`、`max`。
- `GET /api/mem/{sid}/ptrmap` — 导出可保存的指针图。
- `POST /api/mem/{sid}/ptrmap/save` — 存指针图。
- `POST /api/mem/{sid}/ptrmap/check` — 校验导入的指针图对实时内存。body：`paths`、`base`、`offsets`、`target`。

**解析 / 模块 / 区域**
- `POST /api/mem/{sid}/resolve` — 求值 CE 地址表达式（模块+偏移/指针链）。body：`expr`、`type`。
- `GET /api/mem/{sid}/modules` — 已加载模块（模块+偏移解析用）。
- `GET /api/mem/{sid}/regions` — 内存区域。query：`kind`、`writable`。
- `GET /api/mem/{sid}/link/http` — 内存值关联到 HTTP 流量。query：`addr`、`len`、`q`。

**反汇编 / 调试**
- `GET /api/mem/{sid}/disasm` — 反汇编 x86。query：`addr`、`count`、`bits`(64)。
- `GET /api/mem/{sid}/debug/disasm` — 调试器反汇编。
- `GET /api/mem/{sid}/debug/stack` — 栈。query：`rsp`、`count`。

**监视点（硬件断点，【主动】）**
- `POST /api/mem/{sid}/watch` — 装最多 4 个硬件断点。body：`addr`、`size`、`mode`(w|rw|x) 或 `watches:[...]` 批量。
- `GET /api/mem/{sid}/watch` — 监视状态/命中。
- `POST /api/mem/{sid}/unwatch` — 移除监视点并 detach。

## 8. 进程 Hook / 注入（Frida，【主动】）

上传/附加 Frida agent，注入 JS hook。典型：`hook/procs → hook/attach(pid,agent) → hook/events`。

- `GET /api/hook/status` — hook 后端状态。
- `GET /api/hook/procs` — 可注入进程列表。
- `GET /api/hook/agents` — 可用 agent（内置 + 上传）。
- `POST /api/hook/agents` — 上传自定义 Frida JS agent【主动】。body：`name`、`script`。
- `DELETE /api/hook/agents/{name}` — 删自定义 agent。
- `POST /api/hook/attach` — 附加 agent 到进程【主动】。body：`session`（`pid`/`spawn`/`agent`/`args`）。
- `POST /api/hook/detach` — 分离。
- `GET /api/hook/sessions` — 活动会话。
- `GET /api/hook/events` — hook 事件流。
- `POST /api/hook/native/attach` / `GET /api/hook/native/status` — Go 原生 DLL 注入（仅 Windows）。

## 9. 微信小程序与公众号（自研宿主 / wxhook / wxauto / wxapkg / mp，【主动】）

无需打开官方微信客户端的**自研 WMPF 小程序宿主**（`/api/wxdesk/*`、`/api/wxhost/*`、`/api/ilink/*`，伴生 `bin/capx-wxshim.exe`）与**公众号独立 Chromium 壳**（`/api/mp/*`）见 [自研小程序宿主与公众号壳](references/isolated-wechat.md)（旧 Windows Sandbox `.wsb` 方案已移除）。以下是针对已运行 `WeChatAppEx` 进程的 DevTools 强开、网络捕获、结构化自动化与 `.wxapkg` 解包路径：

**DevTools / CDP / 网络与门禁**
- `GET /api/wxhook/status` — 小程序 DevTools hook 后端 + 已注入 pid；同时返回 `capture` 与 `capture_transport`（Frida / WinDivert）。
- `GET /api/wxhook/procs` — 列 WeChatAppEx 进程（标主宿主、检测版本）。
- `POST /api/wxhook/enable` — 注入版本匹配的 Frida agent 强开 DevTools。body：`pid`（0=自动选择主 WMPF 宿主）。
- `POST /api/wxhook/disable` — 分离所有 wxhook 会话（无请求体要求）。
- `POST /api/wxhook/cdp/start` / `POST /api/wxhook/cdp/stop` / `GET /api/wxhook/cdp/status` — CDP 桥（:9421 + 代理）启停/状态。
- `POST /api/wxhook/cdp/eval` — 在小程序里执行 JS（路由跳转/云函数调用基于此）。body：`expression`。
- `POST /api/wxhook/cdp/call` — 调受限 CDP 方法。body：`method`、`params`、`timeout_ms`（默认10s，最大30s；仅 Runtime/DOM/Input/Page/Network/Emulation 域）。
- `POST /api/wxhook/capture/start` — 启动小程序流量捕获；body：`pid`、`pids`、`watch`（默认 true）、`upstream_proxy`（`auto`/`direct`/`http://127.0.0.1:PORT`）。Frida 可用时走 Frida 重定向；否则直连模式可回退到 WinDivert（要求该构建含 WinDivert 且有权限）。不修改系统代理，已有连接不会迁移；切换上游前先 stop。
- `POST /api/wxhook/capture/stop` — 停止捕获并清理本实例创建的透明监听/代理桥。
- `GET /api/wxhook/net/status` / `POST /api/wxhook/net/start` / `POST /api/wxhook/net/stop` / `GET /api/wxhook/net/events` / `POST /api/wxhook/net/clear` — 小程序 CDP 网络事件监听、读取与清空。
- `GET /api/wxhook/gate/status` / `GET /api/wxhook/gate/scan` / `POST /api/wxhook/gate/enable` / `POST /api/wxhook/gate/disable` — 小程序加密门禁扫描与启停。
- `GET /api/wxhook/ilink/status` / `POST /api/wxhook/ilink/enable` — iLink 通道状态与启用。

**小程序 CDP 自动化（项目内 wxauto）**

这里的 wxauto 是本项目的 `/api/wxhook/auto/*`，不是操作 PC 微信聊天窗口的同名 Python UI 自动化库。需要截图、坐标点击和小号隔离时使用 wxdesk；操作实际手机时使用 mobile。
- `POST /api/wxhook/auto/start` / `POST /api/wxhook/auto/stop` / `GET /api/wxhook/auto/status` — 启停/状态。start body：`max_actions`、`max_depth`、`settle_ms`、`include_risky`、`input_values`；start 异步返回 202，并为每个动作记录前后路由及新增 HTTP transaction 差分。
- `GET /api/wxhook/auto/screenshot` / `GET /api/wxhook/auto/snapshot` — PNG 截图 / UI 快照；snapshot 可用 query `screenshot=1` 同时内嵌 base64 截图。
- `POST /api/wxhook/auto/click` / `POST /api/wxhook/auto/input` / `POST /api/wxhook/auto/scroll` / `POST /api/wxhook/auto/back` — 点/输入/滚/返回。click/input 定位字段：`element_id`、`selector` 或 `text`；input 另有 `value`、`clear`；scroll body：`delta_x`、`delta_y`（都为0时默认向下滚560）。

**小程序包（wxapkg）**
- `GET /api/wxapkg/scan` — 枚举缓存的小程序并解析名字。query：`root`。
- `POST /api/wxapkg/unpack` — 读 .wxapkg（必要时解密）解包。body：`path`、`outdir`、`appid`、`reconstruct`、`rules`。
- `GET /api/wxapkg/read` — 读某个解出文件内容（沙箱在 dir 内）。query：`dir`、`name`。
- `GET /api/wxapkg/rules` — 内置默认提取规则集。

## 10. 项目 / 会话宏 / 策略 / 审计 / 运行时 / 脚本

- `GET /api/project/export` — 打包当前工作状态下载。
- `POST /api/project/import` — 载入 bundle（替换代理配置/inline 规则/脚本/地址列表）。
- `GET /api/session` — 配置的宏、会话规则、实时变量。
- `POST /api/session` — 替换宏与会话规则。body：`name`（宏/规则集）。
- `POST /api/session/run` — 按名跑存储宏，返回 transcript + 变量。body：`name`、`conn_id`。
- `POST /api/session/ws/run` — 向在线 WS 注入存储的 WS 宏。
- `GET /api/scripts` / `POST /api/scripts` / `DELETE /api/scripts/{id}` — 脚本增删查。
- `GET /api/scripts/{id}/log` — 脚本日志。
- `GET /api/policy` — 当前安全策略（active 模式 + 鉴权态）。
- `POST /api/policy` — 切 active-mode 开关（放开主动写；会被审计）。body：`allow_active`。
- `GET /api/audit` — 近期安全审计条目（主动操作尝试 + 策略变更）。
- `GET /api/keylog` — 已收 TLS keylog 行数。
- `POST /api/keylog` — 灌 keylog 行（JSON `{"lines":[]}`/`{"text":""}` 或 raw SSLKEYLOGFILE）。body：`lines`、`text`。
- `GET /api/keylog/export` — 导出为 SSLKEYLOGFILE（Wireshark `tls.keylog_file` 用）。
- `POST /api/runtime/shutdown` — 关停 captured 进程（会断本实例后端）。当前支持带 `expected_instance_id`、`expected_generation` 条件核对；重启部署前从本次 runtime/health 取值，避免关停其它实例。
- `DELETE /api/history` — 清空抓包历史（慎用，不可逆）。
- `GET /health` — 健康检查（免鉴权），返回是否 memscan_ffi 等。
- `GET /api/stream` — SSE 实时事件流（http_tx/ws_msg/proxy_* 等），仪表盘实时更新的后端。

---

## 查 handler 精确入参（参数拿不准时）

本手册参数是历史提取的提示。要某端点确切的 body 字段/类型，先核当前安装版本的 schema；有匹配版本源码时读 handler 与策略校验。缺源码或端点不存在时，仅将该能力标为待核实/不可用，不凭旧条目猜别名并连续调用：

```bash
# 已知路径 → 找 handler 名 → 读函数体（看 json:"..." 结构体）
CAPX="$CAPX_HOME"  # 本机安装/源码路径；缺后端源码时以实际响应/schema核验
rg -n 'repeater/send' "$CAPX/internal/api/"          # 找注册行拿 handler
rg -n 'func.*repeaterSend' "$CAPX/internal/api/"     # 读 handler 体

# 重新定位当前源码的端点注册（还需核动态注册及分组路由）
rg -n 'HandleFunc\("[A-Z]+ [^"]+"' "$CAPX/internal/api/"
```

## 写类安全闸（`-allow-active`）

标【主动】的能力与后端版本/配置相关，先读取本实例 `GET /api/policy` 与对应能力状态，实际拒绝按响应记录，不预设所有 POST 允许或所有写都禁用。wrapper 的 `CAPX_MCP_ACTIVE=1` 可用于启动所支持的 active 配置；直接 REST 不存在另一个 MCP 调用方安全闸，已有实例是否采用新配置也须复核。只有本任务需要且已授权相应动作时调整 policy/启动设置，保存原值、作用实例与恢复；不因重连静默改系统/其它会话设置。

## 红线（越权/写测试）

越权/主动写测试的红线——先加后删、不动别人已有对象、保护用户现有不可恢复会话（独立可恢复自有身份可验证logout/revoke）、改绑改密过了立刻改回——一律认 `skills/skill` 与 `rules/`，本技能不另立一套。本技能只提供 capx 的能力入口。

## 常见坑

- 查本机 REST 用明文 http，**不加 `-k`**；`-k` 只在经 18090 代理访问 https 目标时用（Git Bash curl 不信任 capx CA）。
- captured 可以独立常驻，退出 Claude 不代表后端退出；复用前核本槽 health/身份与代理，进程退出、版本/配置变化或重启后按 §0 恢复。
- 项目默认代理由首次页面操作自动准备，API/代理/目录以browser_capture_status为准；旧连接尚未重连时不会热变代理。显式独立wrapper或手动代理仍核真实配置和就绪状态，不能拿0条历史当作没有请求。JSR还须核对当前有效配对，不能从固定共享slot借流量。
- 仪表盘 UI 是 `//go:embed` 编进 captured.exe 的：改了 `internal/ui/static/index.html` 必须重编 captured + 重启才生效。
- 2026-11-24 版已移除旧 Windows Sandbox `.wsb` 隔离微信方案，改为自研 WMPF 宿主（依赖 `bin/capx-wxshim.exe`）与 `/api/mp/*` 公众号独立壳；不要再调用已废弃的 `/api/wxdesk/prepare` 或 `/api/wxdesk/start-environment`。
- 小程序页面截图、CDP 注入、移动端代理/VPN 就绪与实际 HTTP 解密分别记录证据，不能互相替代。
