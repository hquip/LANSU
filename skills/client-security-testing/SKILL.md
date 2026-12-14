---
name: client-security-testing
description: 前端自有源码审查与防御回归：将 DOM/Stored XSS、PostMessage、原型链风险的 Sink 定位到开发者浏览器夹具，核对运行时效果，不把字符串反射当执行。
mcps: [apitest]
---

# 前端 Sink 与浏览器防御回归

## 显式启用

默认管理安装不会自动向 worker/pentest 或新角色授予本技能或新工具。管理员在技能管理中给预定角色启用 `client-security-testing`，在工具管理中仅绑定 `mcp__apitest__validateClientRegression`，同时启用该角色的 apitest MCP 可见性。已有配置的 `LANSU_APITEST_ALLOWED_TOOLS` 如有额外限制，需显式包含此工具。`mcps: [apitest]` 不是授权，不应扩大到全部 APITest 工具。`selftest-catalog-parity.mjs` 验证显式允许/拒绝的真实 stdio 调度；不代替宿主数据库角色授权测试。

只分析自有源码与已采集材料；浏览器测试只运行开发者自有的隔离回归夹具。不要将第三方页面、现实身份、待执行脚本、回连 URL 或漏洞载荷传给验证器；它不启动浏览器、不拼接攻击输入。

1. 按 `js-analysis` 从已有 AST 索引定位 DOM 写入、模板渲染、MessageEvent 处理或对象合并。单独引用源和 Sink 的文件行号、输入约束、净化/可信类型或安全对象边界；只有 Sink 或字符串反射时不能下结论。
2. 在应用自有浏览器回归中先校准独立观察器：捕获无害的应用测试事件，正常/变体/恢复每次用独立证据引用。校准只证明观察器工作，不证明目标行为。

| 面 | 浏览器断言与独立观察 |
|---|---|
| DOM XSS | 合成标记只以文字渲染，没有意外 DOM 节点或受监控的运行时副作用；不以响应正文匹配当执行。 |
| Stored XSS | 自有一次性存储对象由新文档独立读回，断言相同渲染约束；不能用当前页面回显代替持久性。 |
| PostMessage | 检查接收方对 origin、source、消息 schema 的门禁，断言拒绝后无受保护处理器副作用；合成 MessageEvent 只能测处理器，不能证明多源浏览器投递。 |
| 原型链 | 固定 schema 或白名单合并，断言应用对象和新对象继承状态未被意外改变；不修改全局原型或使用利用链。 |

3. `validateClientRegression` 收集 `sourceReviewRef`、经过校准的 `observerEvidenceRef/observerControlObserved`，以及 `baseline/variant/recovery`。对照用同一 `fixtureId`、不同 `evidenceRef`；`expectedEffectObserved` 表示该用例确实走到观察点并测得预期的正常或拒绝行为，`unexpectedEffectObserved` 必须有真实浏览器观测，而不是响应中出现标记。持久化用例另标 `freshDocument`。
4. 截断、无法启动浏览器、缺少新文档、未运行观察器时标 UNTESTED。候选不能替代原始运行时证据与独立复核；`NO_SIGNAL` 仅限该夹具。保存源码锚点、浏览器观察、完整对照和恢复结果，凭证和环境秘密不进入记录。

## 四段式原理结构

按统一的 [四段式原理模板](../research-workflow/references/library/rules/four-part-principle-template.md) 组织分析与沉淀：

1. **前置指纹 / 触发特征**：从 `js-analysis` AST 索引定位可控 Source（URL/hash/storage/API 响应/MessageEvent）与高危 Sink（`innerHTML`/模板渲染/动态跳转/`postMessage` 处理器/对象深合并），附文件行号与框架净化配置。
2. **底层机理 / 缺陷根因**：数据通道与执行/渲染通道错配——未经过安全编码或 Trusted Types 门禁进入 DOM/模板上下文、跨源消息缺 `origin`/`source`/schema 校验、对象合并未做键白名单导致原型属性污染。
3. **基础验证构造与对照**：在开发者隔离浏览器夹具中先校准独立观察器，再采集同一 `fixtureId` 的 `baseline`/`variant`/`recovery`（存储型须由 `freshDocument` 独立读回）；以真实运行时观测为判据，不把响应字符串反射当执行。
4. **常见拦截点与等价变形**：CSP、Trusted Types、前端净化库与消息过滤；按渲染上下文（HTML/属性/脚本/URL/MessageEvent schema）核对净化与白名单边界是否一致生效，不构造武器化外带利用脚本或第三方页面攻击载荷。

## 本地回归

`LANSU_TEST_CHROME=$(command -v google-chrome) node --test apitest/sources/selftest-client-regression.mjs`。此固定 HTML 夹具使用合成数据，DOM 模拟持久读回，PostMessage 使用合成事件，只验证观察和比较流程；不代表某个部署已实测。未配置 Chrome 时只运行纯离线验证器测试。
