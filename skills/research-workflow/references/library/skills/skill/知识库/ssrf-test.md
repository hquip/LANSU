> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# SSRF 测试手册

本篇负责流程与判据；完整入口目录见 [ssrf-surfaces.md](ssrf-surfaces.md)，差分、盲测、重定向与异步技巧见 [ssrf-validation.md](ssrf-validation.md)。这些入口是候选，不代表相关产品天然有漏洞。


**所有SRC先查官网选专用靶。** 动态验证前主动读取当前SRC官网的规则、SSRF测试说明和公告，保存SSRF专用完整URL/用法/预期响应及来源。找到先按原要求使用；已记录的自建DNSLog可作无回显补充观察，无官方靶时确认未指定且有查证依据才用其它主验证地址。无法访问、未登录或没有历史记录是未决，不能回退到127/localhost/元数据。状态、记录与 `ssrf-target-plan.mjs` 用法见框架根 `rules/ssrf-proof-target.md`。

官方验证设施与访问方式分别分析。正常基线成立后，按 [直接可达与绕过分支](ssrf-validation.md#bypass-decision) 定位URL检查、解析/跟跳及子资源/异步消费者；“保留官方完整地址”不等于只能直连，一次拒绝不代表不存在其它有据路线。

## 1. 按实际请求链建模

`外部输入 → 解码/查表/拼址 → 保存或入队 → 请求执行者 → 解析/DNS/连接 → 重定向或子资源 → 结果接收者`

对每条链记录：谁能控制哪些输入、谁实际发请求、应允许哪些目标/操作、何时触发、结果对谁可见。字段可能是 URL，也可能是 host、endpoint、provider、对象 ID、文档关系、远端响应里的 Location/资源引用。

**常见注入点**按目录分组逐项匹配当前业务：远程导入、渲染子资源、Webhook/通知、身份和配置元数据、数据连接器、构建/包代理、对象存储回源、AI 检索/模型/多模态输入、后台索引/重试。抓包没见 `url=` 不是无入口；没有相关功能也不需要臆造接口。

还要匹配 PKI 证书验证后续请求、SAML 元数据/后通道、JSON-LD/XInclude/XSLT 加载器、GIS 外部资源。已有身份/仓库/分页入口分别深化 WebFinger、认证 realm、异步状态查询；非 HTTP 客户端记录后续连接。目录 I 组与验证手册 §13 给出具体对照及启用前提。

## 2. 验证顺序与成立条件

**资源前提先与真实业务对齐。** 按 [资源场景](../../../rules/ssrf-resource-scenarios.md) 区分直接URL、有效文件内部引用和媒体清单；载体格式、后缀/MIME/真实字节、引用支持、消费者、触发和产物分别取证。`ssrf-resource-fixture.mjs` 可生成PNG/PPTX/PDF/MP4基线和按任务策略引用的PPTX/HLS；PDF/MP4本身不带外联机制，旧PPT不换后缀伪装。官方完整URL不任意附后缀/改query，不兼容时查官方适用设施或记局限；格式失败不判无SSRF。

1. 先主动查当前SRC官网，按 `rules/ssrf-proof-target.md` 保存查证状态和SSRF专用完整地址；found先用官方，可显式选择已记录的DNSLog补充观察；无官方靶时，有依据的confirmed_absent才用其它主验证接收端。已知官方设施但本机连接失败且有尝试证据的 unreachable，可按规则用受控接收端推进官方待核分支；不是自动确认漏洞，也不代表未查规则可借此放行。选靶校验不ready时暂缓依赖该地址的动态分支。
2. 建立正常允许基线，记录身份、功能动作、输入位置和执行阶段；每个变体用独立关联标记。
3. 区分直接可达与受哪项约束阻断；根据真实校验与消费链选择解析、重定向、子资源或异步对照。正常允许的公网获取不自动算漏洞，受拒也不等于整功能安全。
4. 证明请求是否来自目标服务/worker，排除研究者浏览器、桌面客户端、邮件扫描器等来源。
5. 选择已定义的目标、路径、方法、租户或凭据作用域边界做单变量对照；需要受限网络证据时使用项目提供的测试靶或隔离部署的 canary。
6. 将漏洞是否成立、实际影响与严重程度分开。无需取得或使用云凭据才能承认已证明的越界。

SSRF 的重点是不可信输入使请求越过预期信任边界；正常图片抓取、Webhook 投递或连接测试仅证明功能。DNS 解析记录不等于 HTTP 完成，HTTP 回连也不自动等于越界。概念与信任边界参考 [OWASP SSRF 指南](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)。

## 3. 使用 DNS/HTTP 带外记录验证

本机用户自建平台、API密钥配置与定向查询使用 [ssrf-dnslog](../../ssrf-dnslog/SKILL.md)；`supplemental_targets` 允许官方靶之外的独立无回显观察，完整目的地须先记入同任务策略。

- 给输入、保存、预览、发布、定时执行、重试各阶段分配独立标记；不要把同一地址同时粘贴到浏览器和目标。
- DNS 仅记名称被解析；HTTP/TLS 记录说明相关连接或请求，但要继续归因。
- 保存请求时间、method/path、响应标记与 job/trace ID；UA、来源 IP 单项不足以证明具体应用。
- 观察窗口依据真实任务延迟与重试配置，不无限轮询。没有回连可能是缓存、出网限制、未触发、失败或观测缺失，不应直接记 N/A。
- 查询接口的 received/计数可能覆盖同一分配标签下的历史或其它标记；结合 query_scope、查询起止时间、日志逐条时间及精确 host/path 与本任务关联。DNS 递归缓存、时钟差及分页/截断分别说明，查询成功不等于证据完整。
- 盲 SSRF 可没有业务响应回显；验证层与影响层分别记录。相关技术背景见 [PortSwigger 盲 SSRF](https://portswigger.net/web-security/ssrf/blind)。

## 4. 重点分支（保留既有索引标题）

### 云厂商元数据路径差 / 回环拦了元数据没拦 / 云开发匿名代理

定位代理的调用者权限、实际 method/header、地址校验和运行环境。匿名会话、普通账号、管理账号分别核对预期能力；匿名开放业务本身不证明 SSRF。

云元数据服务是特殊网络信任边界，不作为默认取证目标。用隔离环境的仿真端点或项目指定验证靶检查地址/方法/头的控制能力；记录边界而非内置凭据获取链。不要求读取角色、临时密钥或调用云 API 才算成。单个 403/404/405 不能推定具体元数据版本、全网可达性或整个分支安全。

### 公开 GOPROXY

确认真正的模块代理、元数据发现和 VCS 获取路径；模块名可能经发现文档转换成另一个仓库地址。分别记录入口模块引用、发现响应、下一跳仓库、缓存与 worker，不能把一种 VCS 的行为套给所有实现。

用自有无敏感测试模块和仓库分层放置标记。正常拉取模块属于功能；只有未授权的来源、后续目标或凭据作用域被突破才记漏洞。版本与实现语义核对 [Go 模块参考](https://go.dev/ref/mod)。

### PDF / 截图 / Headless 渲染器 SSRF

确认是目标服务端浏览器消费后，同时读取 [server-browser-security](../../server-browser-security/SKILL.md)。网络请求边界与内核构建、浏览器/容器隔离、云身份是不同分支；已有部署或策略材料可直接审查，不先要求SSRF或RCE成立，也不以正常页面JS或回连确认原生执行。

区分顶层页面、CSS/字体/图片、SVG、frame、媒体等每类子资源，逐类使用自控最小文档。记录最终产物、实际请求日志与渲染进程；浏览器客户端预取不等于服务端渲染器外联。

顶层 URL 通过校验不代表子资源或重定向受相同约束；验证主资源与资源加载器是否共用策略。正常远程图片出现在 PDF 不自动是 SSRF。仅发生 `file:` 本地读取时按文件读取单独定性，不混称网络 SSRF。

### COS / OSS / S3 类对象存储回源与竞态

前提是确实存在远程导入/回源行为，且测试者能控制相关自有对象或回源配置。分别记录客户端、业务 worker、CDN/存储回源者，不能由一端回连推出另一端的网络权限。

使用不同测试 key 比较命中/未命中、过期/重新抓取和重试，不对生产对象循环删写。若怀疑检查与消费不一致，在测试副本用可重复状态切换或同步点证明；正常存储回源不是漏洞。

### 数据源 / JDBC / 连接器

区分 DNS、握手、认证、远程元数据加载、预览查询与后台同步。连接自有端点先记 connector reachability；是否属于 SSRF 要看调用者能否突破产品规定的目标、协议、租户或身份范围。连接成功不证明反序列化或 RCE。

### 非 HTTP 协议 / gopher / 内网服务投递

仅在真实客户端库和功能支持时调查协议选择、协议切换与下游格式，不能因为 URL 看起来合法就假设请求端支持。协议能力测试使用隔离接收器与固定无业务影响的消息，分别记录连接、协议接受、受限动作可达性。

本手册不使用清库、任意命令、服务配置修改、凭据读取等负载来证明 SSRF，也不把内网枚举或后续执行作为收尾要求。原来的自动破坏性示例不再作为探针。

## 5. 覆盖、发现与证据分别记录

| 字段 | 含义 |
|---|---|
| coverage_status | pending/testing/tested/blocked/not_applicable；blocked 写缺条件，N/A 写不存在该功能的依据 |
| finding_status | candidate/source-confirmed/reproduced/not_reproduced；正确阻断的具体变体可以 tested + not_reproduced |
| observation | dns_only/connection/http_request/response_observed；单独保留来源归因及未知项 |
| request_actor | browser/desktop_helper/server/worker/third_party/unknown |
| controlled_parts | scheme/host/port/path/query/method/headers/body/redirect/subresource/config_ref |
| policy_boundary | 预期允许的目标、资源、动作与身份范围；实际跨越内容 |
| evidence | 基线、变体、job/trace、接收端记录、时间窗、清理与复核引用 |

`source-confirmed` 沿用框架约定，指源码层确认缺陷根因，不是“已识别请求来源”；来源记录在 `request_actor` 和关联证据中。`reproduced` 只用于已复现的越界假设，正常功能回连不能使用该发现状态。

无 URL 字段、一次超时、没有回显、统一 403 都不能代替调查；已证明某条路径阻断也不等于其它 worker/子资源都安全。未知来源或缺观测能力要明确留待验证。

## 6. 工具路由

真实操作/抓包用现有浏览器与 capx；协议和报文差分按 `apitest` 实际能力选择。`executionSurfaceInventory` 只能离线生成线索，`safeExecProbePlan` 只是计划，均不能代替 SSRF 实际证据。

如需本地脚本，只处理记录关联、输入解析差异或隔离测试夹具；不假设框架内已有自动 SSRF 扫描器。受控接收端与可用账号缺失时标明受限分支，同时继续源码、路由、配置与异步数据流分析。
