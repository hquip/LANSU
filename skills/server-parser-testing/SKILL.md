---
name: server-parser-testing
description: 服务端输入处理的防御回归：上传、路径及读写、模板、XML、反序列化与 JNDI、命令边界、HTTP 报文与缓存隔离；用自有夹具的消费端记录验证防护。
mcps: [apitest]
---

# 服务端注入与文件解析防御回归

## 显式启用

默认管理安装不会自动向 worker/pentest 或新角色授予本技能或新工具。管理员在技能管理中给预定角色启用 `server-parser-testing`，在工具管理中仅绑定 `mcp__apitest__auditParserControls` 与 `mcp__apitest__validateParserRegression`，同时启用该角色的 apitest MCP 可见性。已有 `LANSU_APITEST_ALLOWED_TOOLS` 若设额外限制，需显式包含这两个工具。`mcps: [apitest]` 不是授权，不应扩大到全部工具。`selftest-catalog-parity.mjs` 测试显式允许/拒绝的真实 stdio 调度，不代替宿主数据库角色授权测试。

仅审查自有源码、配置、开发者回归夹具或已采集的脱敏证据。工具不生成漏洞载荷、不构造请求、不执行命令、不连接目标。没有隔离消费者与观测条件时只作源码/配置检查，不把回显、报错或版本当执行证明。

| 面 | 防御断言 | 低副作用观测 |
|---|---|---|
| 上传 / 多态内容 | 服务端校验类型、大小和授权；文件不进入可执行根，下载隔离 | 使用非执行的合成对象与解析日志，检查拒绝对象没有落盘或发布 |
| 路径 / 任意读写 | 服务端限制规范化后的根目录、阻止符号链接逃逸、逐项鉴权 | 假文件系统的读写计数；不读取宿主文件或客户数据 |
| SSTI | 用户数据与可信模板源隔离，禁止动态模板源 | 替身渲染器记录数据通道与模板通道；单纯文本回显不算求值 |
| XXE | 禁用 DTD、外部实体和网络解析 | 解析器的解析/拒绝事件与替身解析器零调用；不引用宿主路径或回连 |
| 反序列化 / JNDI | 固定数据 schema，不构造动态类型、不做远程查找 | 用内存类型工厂和命名服务的事件计数；不用对象链或外部服务 |
| 命令注入 | 固定可执行文件、不经 shell、按业务规则校验参数 | 只用替身进程执行器记录调用；不执行任何命令 |
| HTTP 走私 | 边缘与源站一致拒绝有歧义报文并关闭连接 | 已有协议合规夹具的解析器事件；不构造串接流量或在共享连接上实测 |
| 缓存投毒 | 私有响应不共享、缓存键对应变体、用户间隔离 | 独立内存缓存的键/命中和合成身份；不影响共享生产缓存 |

1. `auditParserControls` 输入 `surface` 与 `controls`：真实观察到的控制用 true，明确缺失用 false，未知省略或 null。先传空 controls 获取 `notRecorded` 中的精确键名，或按 schema 的 surface 分支选择，不翻译/猜测字段。工具返回 observed/missing/notRecorded；没有缺失不是漏洞排除结论。
2. 从同一隔离夹具取正常对照、预期被拒绝的用例以及恢复后正常对照，每份给不同 `evidenceRef`、相同 `fixtureId`、`complete`、`accepted`、`consumerObserved` 和独立计量的 `effectCount`。计数是该次用例的副作用增量，正常与恢复对照应一致；受保护消费者的定义由应用测试先固定。
3. `validateParserRegression` 比对 `baseline/rejectedInput/recovery`。危险消费者事件或副作用只形成候选；无消费者事件但未拒绝属于信号。缺夹具、截断、观测或对照失败时为 UNTESTED。
4. 如需候选登记，先用 `record_fact` 或 `research_save_case` 保存脱敏配置、消费者事件和恢复证据；`report_finding` 后仍需独立核对。不以任何离线工具替代实测。

回归：`node --test apitest/sources/selftest-parser-regression.mjs`，无网络、文件探测或命令。
