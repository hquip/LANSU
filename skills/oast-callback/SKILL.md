---
name: oast-callback
description: 原生 OOB/OAST 盲打回连：按 task_id+intent_id 用 oast_register 在本机自建 HTTP+DNS 接收器签发唯一回调标识，植入盲打载荷(Blind SSRF/XXE/RCE、Blind SQLi OOB、Stored XSS 回连、JNDI/模板注入)，用 oast_poll 查真实回连。收到回连自动反写探索图与流量证据，但仅作坐实触发的旁证，确认仍走 report_finding 与验证门槛；只对本地/明确授权目标植入。
reference_aliases:
  library: ../research-workflow/references/library
---

# oast-callback

自建、原生的带外(OOB/OAST)盲打回连闭环，取代对外置 DNSLog 平台的依赖。接收器只入站接收回连、从不向目标发请求，因此不触碰现有出口授权边界(server/egress_probe.go)；目标能回连，仅因你在授权范围内植入的盲打载荷携带了本机签发的 token。

## 流程

1. 先取得当前任务的真实注入点/源码上下文与所属意图(intent)。只对本地或已明确授权的目标植入回调。
2. `oast_register(intent_id, vuln_class, note?, ttl_minutes?)` 为「当前任务 + 该意图」签发唯一 token，返回：
   - `callback.domain` / `callback.dns_name` = `<token>.<public_host>`
   - `callback.http_url` = `http://<token>.<public_host>[:port]/`
   - `callback.http_path_url` = `http://<public_host>[:port]/<token>`（无 wildcard DNS 时的回退）
   - `receiver_enabled`：接收器是否已启用（未启用时仍可签发，待管理员开启后才会收到回连）
   `intent_id` 必须是本任务的意图节点；不虚构 token，也不把元数据/本地地址当默认目标。
3. 按漏洞类别把回调地址放进受控可观测载荷（**不构造武器化利用链，禁止通过 OAST 执行 JNDI 盲打 RCE 利用**）：
   - Blind SSRF：让目标请求 `http_url` 或解析 `dns_name`。
   - Blind XXE：外部实体/参数实体指向 `http_url` 或 DTD（仅用于无害解析边界观测）。
   - Blind SQLi OOB：用 DBMS 的外联观察原语触发 `dns_name`（仅作语义验证，不执行破坏性写入）。
   - Stored XSS 回连：受控测试标记在真实浏览器渲染后回连 `http_url`，证明存储型载荷被执行。
   - 模板/命令边界观测：仅在明确授权且已通过范围门禁的隔离场景下观测无害 DNS/HTTP 解析；JNDI/反序列化方向只做配置与代码层检测/加固，不用 OAST 触发盲打 RCE。
4. `oast_poll(token, limit?)` 查该 token 收到的真实 DNS/HTTP 回连（只返回属于当前任务的 token）。空结果正常——目标未触发或尚未回连。

## 四段式原理结构

按统一的 [四段式原理模板](../research-workflow/references/library/rules/four-part-principle-template.md) 组织分析与沉淀：

1. **前置指纹 / 触发特征**：确认目标存在无回显/异步出站消费者（SSRF、XXE、OOB SQLi、异步渲染 Stored XSS），且本机 OAST 接收器已启用、当前目标在授权范围内。
2. **底层机理 / 缺陷根因**：目标后端或下游异步处理器在未限制外联协议/目标域的情况下解析用户可控标识，触发 DNS 查询或 HTTP 请求。
3. **基础验证构造与对照**：按 `task_id + intent_id` 调用 `oast_register` 签发唯一 token，记录注入请求与 `oast_poll` 真实回连作为对照旁证；DNS/HTTP 命中只证明触发点可达，确认漏洞仍须结合业务语义走 `report_finding` 与验证门槛。
4. **常见拦截点与等价变形**：出口防火墙阻断 HTTP 但放行 DNS、无 wildcard DNS（改用 `callback.http_path_url`）、协议白名单或异步延迟；仅在授权范围内切换等价可观测通道（DNS vs HTTP path），不虚构回连、不把元数据/本地地址当默认目标、不触发已排除的 JNDI 盲打 RCE 原语。

## 回连 → 自动反写

匹配到已签发 token 的回连会自动：
- 绑定 intent 的 token：生成一个候选(candidate) finding，并把该回连合成为 `proof` 流量证据绑定到 finding；
- 未绑定 intent 的 token：生成一个 confirmed 的 fact 节点；
- 每次回连追加一条 activity；按 token 幂等，重复回连不重复建 finding。

回连是「坐实触发点」的强旁证，但 **DNS/HTTP 命中本身不等于漏洞已确认**：是否构成漏洞仍要结合注入点语义与证据判断，确认走 `report_finding` 与现有验证门槛，不把自动生成的候选当作已确认结论。

## 边界与启用

- 接收器默认关闭、默认仅绑回环地址。由管理员在配置(settings `oast.service.v1`)启用并设置 `domain` / `public_host`（以及可选 `public_ip`、监听地址）。
- 默认管理安装不会自动向 worker/pentest 或新角色授予本技能或 `oast_register`/`oast_poll`。管理员在技能管理中给预定角色启用 `oast-callback`，并在工具管理中按需绑定这两个工具。
- 不虚构回连或链接；凭据/私有配置不写入载荷、报告或普通输出。

与 `ssrf-observation`（外置 HTTPS 观察平台路径）互补：本技能是原生自建路径。与 tier-1 注入专项技能配合使用：`sql-injection`、`server-parser-testing`（XXE/反序列化/JNDI/命令边界）、`client-security-testing`（Stored/DOM XSS）、`server-browser-security`。
