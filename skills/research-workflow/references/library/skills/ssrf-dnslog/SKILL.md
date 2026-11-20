> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。


# 无回显 SSRF 与自建 DNSLog

平台登录入口：`https://codexmercury.com/login`，管理页：`https://codexmercury.com/profile`。API 基址：`https://codexmercury.com`。用户已提供该自建平台的 API Key，保存在本技能本机 `.env` 的 `DNSLOG_API_KEY`；环境变量可覆盖。使用 `X-API-Key` 请求头，不把密钥放进回连 URL、命令参数、账本、报告或普通输出。不要调用生成/设置 API Key 的接口覆盖现有密钥。

本技能是已授权研究中的观测能力。它不自动向目标提交请求，也不因 `received=true` 自动判定 SSRF。先结合现有请求、输入消费者与边界假设，选择需要的观察。

官方地址与验证路线分别选择：直接访问已能证明相应边界时保留最小证据；正常基线成立而输入被拦时，先按 [直接验证与绕过分支](../skill/知识库/ssrf-validation.md#bypass-decision) 定位URL检查、解析、跟跳、子资源或异步消费者，再选择有据对照。本平台提供回连与302观测，不会让一个原本不被入口允许的域名自动通过白名单。

能完整跟跳、收到DNS/HTTP日志或回显响应，各自只是观察；是否突破既定边界仍需正常对照与实际消费者证据。没有回连先核触发、有效期、缓存和采集，不用“再生成一条链”代替定位失败层。

## 选择官方靶与补充 DNSLog

按 [SSRF 选靶规则](../../rules/ssrf-proof-target.md) 复用并核对当前 SRC 官方专用完整 URL、用法及来源；有指定先按官方要求验证，保留原 path/query/method。用户自建 DNSLog 用于无回显、异步、不同触发阶段及来源归因的补充观察，不改写官方靶、不冒充官方 FLAG 或 SRC 审核证据。

在当前任务 `资产/ssrf-policy.json` 中，将平台实际分配的独立回连 URL 写入 `supplemental_targets`，使用 `purpose: "blind_ssrf"`、`control_ref` 和实际 method；`control_ref` 引用本任务记录的平台归属、当前用户授权与分配域名的证据，不能填 API Key。选中某个补充观察时，向 `ssrf-target-plan.mjs` 传该完整 `--actual-target`。没有官方专用靶且已查证时，可沿用原来的 `fallback_target`。平台管理/API 地址不是验证目的地。

官方访问/用途尚未厘清时保留 `unresolved`；已知官方设施但本机连接失败且有实际尝试证据时，可按选靶规则记 `unreachable`，用有控制/授权依据的接收端推进 `primary_pending_official` 分支。两者都不将 DNSLog 冒充官方地址，也不自动确认 SSRF；已有授权不因该网络缺口失效。当前没有具体目标研究时，只配置/核对平台，不自行挑选目标测试。

## 使用本机客户端

以下命令从框架根运行；其它工作目录使用脚本的绝对路径。客户端只使用 Python 标准库；查询使用GET，显式`redirect`使用POST创建跳转链接，可能分配一个24小时子域名。`status`与`probe`完全离线。

```powershell
python -X utf8 .claude/skills/ssrf-dnslog/scripts/dnslog_client.py status
python -X utf8 .claude/skills/ssrf-dnslog/scripts/dnslog_client.py subdomain
python -X utf8 .claude/skills/ssrf-dnslog/scripts/dnslog_client.py probe --base-domain '<API实际分配的完整域名>' --case-id case-01
python -X utf8 .claude/skills/ssrf-dnslog/scripts/dnslog_client.py check --subdomain '<API返回的subdomain标签>' --protocol all --since 300 --limit 20
python -X utf8 .claude/skills/ssrf-dnslog/scripts/dnslog_client.py dns-logs --subdomain '<API返回的subdomain标签>' --page 1 --page-size 20
python -X utf8 .claude/skills/ssrf-dnslog/scripts/dnslog_client.py summary
```

1. `status` 只确认本机配置存在；`subdomain` 返回平台分配的 `full_domain`、`subdomain`、`domain/domains` 与 `expires_at`。投递使用 `full_domain`，API `check` 使用 `subdomain` 标签；已实测完整域名或额外标签会被 check 以400“子域名格式无效”拒绝。域名分配有有效期，使用前核 `expires_at`；不从 `/profile` 或 API Key 猜回连后缀。
2. `probe` 根据实际分配域名生成带随机标记的子域名与 HTTP URL，不发 DNS/HTTP 请求。先按平台实际能力确认是否支持该分配域下的更深标签；不支持时使用平台分配的完整域名及 HTTP 路径/时间关联，并明确 DNS 层无法按标签隔离。消费者需要 HTTPS 时显式 `--scheme https`，仍须核接收端支持；API 鉴权始终使用 HTTPS。
3. 将实际回连完整 URL、生成时间、case、输入位置和阶段保存到本任务；同一 URL 不直接放进研究者浏览器自检。自检另生成标记。通过已授权的实际业务动作投递后，记录提交时间、原始请求和 job/trace。
4. `check` 按分配的 `subdomain` 标签、协议和 `since` 时间窗读已存在记录；默认只查询一次。完整回连域名与额外标记保留在本case证据中，不拼进 check 的标签参数。异步任务需要轮询时，根据实际延迟设定有限观察窗口，保留每次查询时间，不因 API 失败重发结果未知的业务操作。DNS 详情可用带子域名筛选的 `dns-logs`；HTTP 记录优先用 `check --protocol http`，不批量读取整个账户其它任务的 HTTP 历史。
5. 原始记录、截断/缺页及查询失败保留在任务受保护证据中。客户端会隐藏平台密钥与常见凭据字段；发布复现材料时从同任务受保护原件核必要报文，不编造缺失值。

完整端点、参数和返回约定见 [API v1.0.0](references/api-v1.md)。脚本不调用业务目标、不创建平台账号、不轮换密钥、不清空日志；API 调用不会跟随重定向发送鉴权头。

## 无回显 SSRF 的302逐跳观察

需要分析真实消费者是否跟随重定向、每跳校验是否一致时，读取 [302接口与取证](references/redirect-302.md)。使用已有基线和当前允许的最终目的地创建1、2或3跳链接：

```powershell
python -X utf8 .claude/skills/ssrf-dnslog/scripts/dnslog_client.py redirect-spec
python -X utf8 .claude/skills/ssrf-dnslog/scripts/dnslog_client.py redirect --url '<允许的最终HTTP/HTTPS完整地址>' --hops 3
python -X utf8 .claude/skills/ssrf-dnslog/scripts/dnslog_client.py redirect-check --check-path '<生成结果原样返回的check_path>'
```

生成结果的`redirect_url/steps`描述预期链，不证明消费者已执行；生成器不会访问最终地址，本机API客户端也不自动打开回连链接。由当前任务已允许的实际业务动作投递redirect_url后，再查check_path，分别核每跳实际status、Location、method和来源。只到第一跳与完成三跳是不同观察；无回显可以有HTTP日志，有日志也不自动构成越界。

默认每个case使用独立分配；需要复用当前自己的分配标签时显式传`--subdomain`，必要时`--domain`选择平台已配置的回连域。保存返回的subdomain、有效期、最终地址与check_path，不从redirect_url猜查询标签；创建超时或响应格式不明不自动重试分配。

管理API的X-API-Key仅发往配置的HTTPS origin。callback及最终地址不带该密钥；redirect-check只接受同平台已知check接口的相对路径，不接受第三方完整URL。读取日志会隐藏平台密钥、常见凭据字段、头列表的敏感value及原始HTTP头行；保留实际Location等相关信息时仍核是否含动态敏感参数。

## 解释回连证据

`received=true` 表示平台在所查询分配标签、协议/时间窗中报告有记录，不保证命中本 case 的精确标记。客户端保留 query_scope、request_started_at/request_completed_at 及原始返回，case_correlation 与 verdict 均未评估。逐条核日志中的名称或 host/path、时间、有效期和任务关联，并区分浏览器、桌面客户端、扫描器、递归 DNS、服务端或 worker；DNS-only 不能写成 HTTP 请求完成，递归解析器 IP 也不是应用 IP。正常允许的远程图片/Webhook 回连不自动是越界；无回连不直接判无 SSRF。

沿用现有 case 的 `ssrf_validation.actual_target`、`request_actor`、`observation`、基线与变体证据，并记录本次 DNSLog 查询、时间窗和关联依据。漏洞成立、影响与 SRC 审核分别按 [研究证据](../../rules/research-evidence.md) 与 [SSRF 验证手册](../skill/知识库/ssrf-validation.md) 判断。

平台不可用时输出实际连接/HTTP 状态，保留恢复条件；不得将“本机已配置”“API 返回成功”或“暂无日志”写成目标已测试/不存在漏洞。
