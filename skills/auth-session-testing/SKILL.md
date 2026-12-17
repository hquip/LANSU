---
name: auth-session-testing
description: 授权认证会话专项：OAuth2/OIDC/SSO、重置与验证码、MFA、固定会话与并发吊销、高危业务 CSRF；区分策略信号和真正服务端边界失效（CORS 永久不挖）。
mcps: [apitest]
---

# 认证与会话边界

## 显式启用

默认管理安装不会自动向 worker/pentest 或新角色授予本技能或新工具。管理员在技能管理中给预定角色启用 `auth-session-testing`，在工具管理中仅绑定 `mcp__apitest__auditAuthFlowPolicy` 与 `mcp__apitest__validateAuthBoundary`，同时启用该角色的 apitest MCP 可见性。已有 `LANSU_APITEST_ALLOWED_TOOLS` 若有额外限制，需显式包含这两个工具。`mcps: [apitest]` 不是授权，不应扩大到全部工具。`selftest-catalog-parity.mjs` 测试显式允许/拒绝的真实 stdio 调度，不代替宿主数据库角色授权测试。

仅用明确授权的自有测试账号、测试 IdP/邮箱和可恢复对象；不爆破验证码、不锁真实账号、不读取他人会话。验证码/扫码/MFA 缺少人工步骤时标受阻，不绕过人工授权。先 `auth_verify_identity` 验 subject/role，并记录匿名对照；持有 Cookie 不等于服务器仍接受登录。

## 专项矩阵

| 边界 | 小预算变体与实际观察 | 必须排除 |
|---|---|---|
| OAuth2 / OIDC / SSO | 在应用集成测试中断言精确登记 redirect_uri、state/nonce 会话绑定、PKCE S256、code 一次消费 | URL 出现 state 不证明服务端验证；重定向本身不证明凭证泄露 |
| 密码重置 / OTP | 对内部处理器断言令牌由测试账号、用途、有效期约束且只能消费一次；检查旧会话失效策略 | 成功文本/202 不证明密码变更；不枚举验证码或批量发信 |
| MFA | 使用应用测试夹具断言部分认证与完整 MFA 的权限不同，私有资源拒绝部分认证 | 默认登录页不是高保证资源；备用码是显式认证方式 |
| Session 固定 | 用会话层集成测试断言权限提升时更换标识，且旧标识仍处于匿名状态 | Cookie 字符串不变只是信号；需服务端认证结果 |
| 并发 / 注销 / 吊销 | 用应用集成测试断言服务端在策略承诺的范围与时限内使旧会话失效 | 客户端删除 Cookie 不算吊销；区分当前会话与全局注销 |
| CSRF | 仅测可改写他人核心业务状态的写操作；自有浏览器回归用例断言拒绝不合规来源或令牌且独立状态读回未发生写入 | 登录/注销/无状态变更的泛 CSRF 不挖；API 层缺 token 差异不证明浏览器行为 |
| CORS | **永久不挖（遵循 `cors-vuln-report-priority.md`）**，除非用户当次指令明确点名要求验证 | 不将 CORS 排入常规测试矩阵、不发起批量 Origin 反射探测、不上报 CORS 发现 |

`auditAuthFlowPolicy` 离线输入 callbackUrl（配置的 redirect_uri，不是附 code 的最终 URL）、allowedCallbacks 精确名单、authorizationUrl、会话 expectedState/expectedNonce 或 cors 对象。输入只使用合成测试值（或一致替换的占位符），不得传入有效令牌。仅输出信号，不发送请求，也不代验证 IdP 后端。

`validateAuthBoundary` 检查已收集且脱敏的 baseline/probe/negative，每份含 evidenceRef/complete/status/body；subjectPath、expectedSubject 和 protectedPath/protectedValue 必须落在真实受保护响应上，禁止使用通用 success=true。附 lifecycleRef、lifecycleDescription、sameObjectRef；负对照须明确 401/403 或受保护字段 false。重置/MFA/吊销的实际前置动作和时间关系须由原始证据独立核对，验证器不鉴真调用方叙述。CSRF 单列浏览器回归和状态读回，不用读取权限验证器代替。

## 四段式原理结构

按统一的 [四段式原理模板](../research-workflow/references/library/rules/four-part-principle-template.md) 组织分析与沉淀：

1. **前置指纹 / 触发特征**：识别认证协议与会话机制（OAuth2/OIDC/SSO、Cookie/JWT/Opaque Token、MFA、重置/换绑流程、高危写操作 CSRF 校验）及受保护资源的真实服务端主体校验点（不测 CORS）。
2. **底层机理 / 缺陷根因**：客户端策略信号与服务端边界脱节——`redirect_uri`/`state`/`nonce` 未与会话绑定、部分认证（未过 MFA）可达高保证资源、权限提升未轮换会话标识、注销只删客户端 Cookie 未吊销服务端状态、令牌用途/时效/一次消费缺失。
3. **基础验证构造与对照**：用明确授权的自有测试账号、匿名对照与可恢复对象做正常/变体/负对照三份独立证据；受保护字段须落在真实受保护响应上，禁用通用 `success=true`；由原始证据独立核对前置动作与时间序。
4. **常见拦截点与等价变形**：网关鉴权、前端路由门与 CSRF Token；按同义入口（旧版本路径、移动端/管理端共享接口）核对服务端边界是否一致生效（不展开 CORS 探测）。**排除武器化原语**：不执行 JWT 弱密钥爆破/伪造重放，不做验证码爆破或锁号，相关 JWT/算法配置问题仅做脱敏检测与加固建议。

## 执行与取证

- 本技能只评估开发者自有回归夹具或已采集证据，不构造/发送绕过请求。原始证据按任务存储，仅传身份/会话引用，禁止日志记录密码、OTP、code、Cookie、JWT。
- 验证后恢复密码、MFA、会话策略和测试状态，确认额外会话已注销，保存正常/负对照、生命周期动作、浏览器观察与清理结果。工具最多 CANDIDATE；走 `report_finding` 与独立复核，不宣称自动证实。

离线回归：`node --test apitest/sources/selftest-auth-boundary.mjs`（无网络、无真实身份）。
