> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# capx 抓包配合流量取证指南

> 抓包只在**已授权**目标上做（见 `rules` 的 security-research-context / dig-scope-workflow）。
> **已有流量优先用本项目MCP读取**：列表选择后，详情须传同一项的完整source和ID；技能指导实例归属与材料筛选，工具不可用时才考虑同项目REST。端点线索见独立[capx技能](../../capx/SKILL.md)，194个端点是历史手册口径，当前能力与入参以安装版本schema、实例策略为准。本篇说明工具分工与已有证据关联，下文REST路径须核当前版本及项目实例，不能替代来源绑定或为读取历史重发业务请求。
> **默认被动读取**；重放、内存写、Frida、透明重定向等按本实例 `GET /api/policy` 与能力状态判断。`CAPX_MCP_ACTIVE` 是 wrapper 启动配置，直接 REST 没有额外 MCP 调用方双闸；HTTP 方法也不等于业务副作用级别。见 capx 技能「写类安全闸」。抓到的报文按 `vuln-report-format.md` 保留真实证据。

capx = 本地多层抓包工具（Go+Rust），四层能力：L7 HTTP/S MITM 解密（自签 CA）、L3/L4 裸包、Frida 进程 Hook（拿加密前明文）、CE 式内存扫描。SRC Web 挖洞主线用 **L7 MITM + 改包重放** 就够；后三层是拿不到明文 / 客户端目标时的进阶手段。

**后端由谁起**：本框架默认PROJECT_CAPX_CAPTURE=1，选择项目/账号后由首次页面操作准备该scope的captured，再启动代理Cloak。API、代理和stateDir以browser_capture_status为准，状态/历史读取不启动后台。**已有请求/响应优先读取本项目capx事务**，浏览器网络详情补明确缺口及页面/发起者。显式独立wrapper另按capx skill §0核自己的实例，slot端口仅为示例，不代替项目scope，也不为看历史另起共享后台。监听、health或SELFTEST不替代实际记录；token缺失/错误或空历史分别记录，不推成没有请求。读取本机REST使用明文http，不加-k。

## 何时用 capx（和 playwright / js-reverse / web_fetch 的分工）

| 需求 | 用谁 |
|------|------|
| 读取实际经过本项目代理的HTTP(S)历史请求/响应、按来源过滤 | **capx优先**（SKILL.md §1）；浏览器网络详情补缺失证据 |
| 改一个请求重放（越权换 id、删参、改 method）验证 | **capx** Repeater（SKILL.md §2 改包/重放） |
| 竞态 / 并发重放、批量枚举 | **capx** intruder / turbo（写类，SKILL.md §2） |
| 证书固定或请求体自定义加密、代理抓不到明文 | **capx** Frida Hook / keylog（SKILL.md §8 Hook/Frida） |
| 桌面 / 小程序 / 非浏览器进程的流量 | **capx** 系统代理 / 透明 / 小程序 Hook（SKILL.md §4 / §9） |
| 点按页面、填表、跑多步 UI、页面截图 | **playwright**（`playwright__*`，见 `playwright-browser-mcp.md`） |
| 前端 JS 断点、扒签名 / 加密参数生成逻辑、扒隐藏接口 | **js-reverse**（见 `js-reverse-guide.md`） |
| 纯静态拉个公开 URL、无交互 | 内置 `web_fetch` |

典型组合：js-reverse 扒出加密参数怎么生成 → capx 抓到真实请求 → Repeater 改 id 重放验证越权 → 报文原文进报告。

## App 动态抓包闭环（不是只看历史包）

App **HTTP 动态业务分支**把一次功能动作和一组真实报文对应起来：确认设备/模拟器流量经过本次输出的代理（slot 1 的 `127.0.0.1:18090` 仅是本机示例；设备须能实际访问该代理地址）→ 只操作一个自己的功能 → 过滤该 App 的 Host → 保存请求/响应 → 回 `mobile-app-test.md` 做对象和 A/B 差分。后台/Push 功能记录对应触发事件，不强求 UI 点击；IPC、离线解析和源码审计使用自身证据，不必产生 HTTP。静态 path 只是候选，不替代该业务分支的动态请求；一次抓通只证明链路可用，不代表全部功能已测。

建议每个功能记录：

```text
case_id / App包名 / UI动作 / 时间窗口
host path method / Cookie·Token·签名形态 / body字段
uid·homeId·did·shareId 等对象 / 响应基线 / 变体响应
capx HTTP id / curl 或 req_raw·resp_raw / 清理动作
```

### App 抓包预检（端点见 SKILL.md §0/§1）

```text
GET /health                              # 确认 captured 存活、各后端能力
GET /api/proxy/status                    # 记录 running 与真实 addr（slot 1 应为 127.0.0.1:18090）
设备/模拟器代理 = 上一步 addr
操作一个无敏感的自有功能
GET /api/http?host=目标API域&limit=50     # 看该 App 是否入库
```

如果历史只有浏览器或系统流量，不要直接进入重放：先修设备代理、HTTP/3、证书信任或 App 自建网络；如果有记录但请求体是密文，再转 `frida-hook-guide.md` 的加密前 Hook。设备代理通了但 App 仍无记录，才检查 pinning、QUIC、native/自定义 Socket。

### 重放边界

先用 `GET /api/http/<id>` 保存自有基线，单变量对照用于归因，再覆盖有依据的组合与生命周期分支。逐项拆解 path/query/headers/cookies/body/form/JSON/multipart、数组/嵌套对象、键名/字段名、版本参数和响应带出的字段，不限对象 ID。读取最小必要测试数据；写操作使用自建可恢复对象并清理，不把最小伤害变成只读或单 payload 覆盖。报文、对象/状态差分与清理记录一起写入 case 卡片，不以 `200` 或统一 `401` 单独判定。

## 快速上手：一次 HTTP/S 抓包最小闭环

### 先确认浏览器流量是否入库
框架默认Cloak项目代理，Playwright与JSR按当前有效会话配对，不固定9222或共享slot。先用browser_capture_status核项目/账号的API、代理和代际，读取该实例已有流量；已存在报文直接取详情。首次获准正常页面请求由框架先准备代理再访问，并核记录来源；早先未经过代理的请求不能补造。下面手动准备路径仅用于明确选择的独立环境，不用于替代已就绪的项目实例。其它应用/设备是否经过代理另核。

### 路径 A：准备整机（端点与副作用见 capx 技能 §5）
先核当前 schema 的 setup 能力；手册中的 `GET /api/setup`、`POST /api/setup/prepare` 是定位线索，`stage`/`enabled` 等入参与实际效果由当前版本确认。保存原系统代理、CA 信任、HTTP/3 与浏览器状态，只执行任务需要且已授权的阶段，并保留恢复方法。旧例 `/api/prepare` 及其 body 不作为当前通用接口；启动回包不等于已抓到请求，仍需自有 canary 关联。

### 路径 B：手动分步（更可控，不动整机，端点见 SKILL.md §4/§5）
```text
1. GET  /health                                    # 确认 captured 存活、各后端能力
2. GET  /api/proxy/status                           # 读取本槽实际代理与 running；需要启动时先核对应 schema
3. CA 信任按当前 setup schema 与任务需要处理，记录原状态及恢复
4. POST /api/setup/browser {url:"https://自有测试页"} # 当前 wrapper 使用此路径；入参与行为再核安装版本
   # 核浏览器实际槽位/代理；不由启动接口名称推定自动装 CA 或关闭 QUIC
5. 若流量缺失，核实际协议；需要改 HTTP/3 时查 setup schema 并保存/恢复原状态
   # —— 在弹出的浏览器里访问、操作目标站 ——
6. GET  /api/http                                   # 列 HTTP 历史摘要
7. GET  /api/http/<id>                              # 取某条完整请求 / 响应原文（req_raw / resp_raw）
```

### 过滤检索历史
`GET /api/http` 支持这些参数（见 SKILL.md §1）：
```text
host=<域名>   method=GET   status=200   scheme=https   q=<关键字>   scope=<target scope>
filter=<Wireshark 式显示过滤>   例：filter=host contains api and status>=400
limit=<最多 200>
```
先 `filter=status>=400` 找异常，或 `host contains <目标> and method==POST` 收敛到写接口。

## 流程一：Repeater 改包重放（越权 / 参数篡改验证，SKILL.md §2）

从 `GET /api/http/<id>` 拿到 `req_raw`，编辑后经 Repeater 重放（`POST` 到 §2 的 repeater 端点，body 带 `{scheme, host, raw:"<编辑后完整请求原文>", follow:true}`）。
- 是否需 active 由当前 backend policy 与实际操作决定；直接 REST 不套历史 MCP 的方法拦截说明。业务写入即使使用 GET/POST，也须有受控对象、终态与恢复。
- 越权典型：自有 A 的成功基线 → 在 A 身份下替换为自有 B 的已知对象 → 对照 B 的正常结果及公开性。`0`/`-1`/空值只验证无效输入处理，不能替代对象归属对照（见 `idor-test.md`）。
- 批量 / 竞态：intruder（枚举，active）、turbo（并发 / 竞态，active，见 `race-condition-test.md`）。

## 流程二：抓不到明文时（证书固定 / 请求体自定义加密，SKILL.md §8）

代理装了 CA 仍抓不到明文（app 证书固定、请求体二次加密）时，绕过 TLS 在**加密前**取明文：

**Frida Hook（拿 TLS 明文）**——先核当前后端 Hook 能力、policy、目标进程调试权限及设备/进程身份：列进程 `GET /api/hook/procs` → 按当前 schema 对自有目标注入 → 关联明文事件 → 清理本次 hook。`CAPX_MCP_ACTIVE=1` 仅影响支持它的 wrapper 启动配置，已有实例策略另核。**keylog（Wireshark 互通）**：按当前 schema 导入自有会话 SSLKEYLOGFILE、导出并关联相应 pcap；只处理本任务数据。具体入参见 capx 技能 §8。

（拿到明文里的签名 / 加密逻辑要复现，转 `js-reverse-guide.md` 扒生成函数。）

## 流程三：进阶层（点到，按需展开，端点全在 SKILL.md）

主线用不到时不必碰；下列能力分别核当前构建、backend policy、设备/进程权限与所需恢复，不把 wrapper 的启动变量当运行时授权结果：
- **裸包 L3/L4**（SKILL.md §4）：`POST /api/captures` 启抓（需 `-tags pcap`+Npcap）→ `/api/flows` / `/api/packets` → 导出 `GET /api/export/pcap`（Wireshark 直开）。
- **内存扫描 / 读写（CE 式）**（SKILL.md §7，50 端点）：`/api/mem/processes` → open → first/next 扫值 → view 读 → write/patch 改（active，慎用）。
- **小程序（微信）**（SKILL.md §9）：`/api/wxhook/procs` → wxhook 抓小程序流量（active）；CDP 自动化 snapshot / screenshot / click；wxapkg 解包看前端。
- **透明拦截**（改整机流量走向，SKILL.md §4）：transparent start（active，Windows 需 `-tags windivert`+管理员，Linux `-tags nfqueue`+root）。
- **OOB / DNSLog**（SSRF / 盲注外带，SKILL.md §6）：`/api/oob/*`、`/api/dnslog/*`。
- **被动扫描 / HaE / 字典**（SKILL.md §1）：`/api/scan/passive`（被动问题）、`/api/hae/*`、`/api/collect/wordlist`（导 fuzz 字典）。

> **端点/入参拿不准时**：先查当前安装版本 schema 或匹配源码的 route/handler 与策略；手册路径只是线索，缺该版本依据时将相关能力记为待核实，不试错调用任意路径。

## 证据取证与截图

抓包类漏洞的证据以**报文原文**为主、截图为辅：

**报文三件套**（进报告的核心）：
- `GET /api/http/<id>` 的 `req_raw` / `resp_raw` —— 完整请求 / 响应原文，直接粘进报告复现步骤。
- `GET /api/http/<id>/curl` —— 导出 curl，给复现命令。
- `GET /api/http/export`（HAR）/ `GET /api/export/pcap`（裸包）—— 需整段流量佐证时附件导出。

**截图**（辅证，证明"页面上真出现了他人数据 / 命令真执行"）：
- 浏览器页面：`playwright__browser_take_screenshot`（见 `playwright-browser-mcp.md`）。
- JS 逆向调试态：js-reverse `take_screenshot`。
- 小程序：capx wxauto screenshot（SKILL.md §9）。
- 截什么：越权→截出**对方**姓名 / 手机 / 证件那一屏；RCE→截命令回显 / flag；改写成功→截前后对照。不截无关满屏、不用截图代替报文原文。

**落进报告**：一律遵循 `rules/vuln-report-format.md`（唯一·永久版式，中 / 高 / 严重三档，匿名闸 / 认钥闸）。报文照抄不改、不臆造字段；定级只认 format，本篇不定级。

## 多项目并发隔离（同时抓好几个目标）

本框架按项目/账号scope自动隔离，目录为 `.browser-session/capx/<scopeHash>/`，每个scope独立API、代理、token、CA、流量库及后端home/data/config；以browser_capture_status为准，不按host过滤后跨项目共用同一库。请求/响应优先读该项目已有capx记录。

以下槽位示例只供显式非框架wrapper使用，不能代替项目自动隔离：

- slot N 自动派生：REST API `19091+N*10`、MITM 代理 `18080+N*10`、库 `%LOCALAPPDATA%\capx\state-<port>`、独立 token。用不同 `CAPX_SLOT` 各跑一次 `CAPX_SELFTEST=1 node cloak-capx.mjs`（见 capx skill §0），两路互不可见。
- **别假设代理端口**——先 `GET /api/proxy/status` 读本槽真实 `addr`（代理比 API 晚几秒开，刚起时轮询确认 `running:true`），再让对应客户端/浏览器指向该 addr。切勿把 A 槽浏览器指向 B 槽代理，否则流量串库、隔离失效。

同一项目/账号续接可复用已确认属于该scope的历史；跨项目不串行复用同一state/token。流量历史保留，切换项目不清库。显式独立wrapper清理也按实际归属与已有授权处理，不以host过滤充当项目隔离。

> 原理：capx 每实例使用独立 API/代理端口、state/token 与配置实例归属；从 wrapper 本次输出取实际目录。缺/错 token 的响应随后端版本核验，当前 wrapper token 缺失自检失败；不能从空历史直接推出没有流量。

## 鉴权与闸门（安全红线）

- **token**：使用本次输出的 `<state>\token`，只验证非空与实际鉴权，不固定长度或假定错误凭据返回空数组。
- **能力状态**：读 `GET /api/policy` 与能力状态核本实例配置；不能把监听/自检当全部抓包或主动能力已验证。
- **主动动作**：wrapper 的 `CAPX_MCP_ACTIVE` 影响支持的启动配置，直接 REST 没有额外 MCP 调用方闸。按后端实际 policy/响应处理，只有本任务已授权且需要时调整本实例配置并保存恢复；见 SKILL.md「写类安全闸」。
- **设备/进程权限**：透明拦截、内存读写、Frida 注入、裸包抓网卡与 CA 安装所需权限依系统、构建和目标而异；权限不足按实际响应记该能力受限，不固定预期状态码，也不阻断可独立使用的代理能力。
- **红线**：仅在用户确有授权的目标上抓包；ARP / 透明 / 内存写 / 小程序自动化对目标或本机侵入性强，非必要不用，用前确认在授权范围内。
