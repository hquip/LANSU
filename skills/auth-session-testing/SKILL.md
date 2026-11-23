---
name: auth-session-testing
description: 授权认证会话专项：OAuth2/OIDC/SSO、重置与验证码、MFA、固定会话与并发吊销、CSRF/CORS；区分策略信号和真正服务端边界失效。
mcps: [apitest]
---

# 认证与会话边界

仅用明确授权的自有测试账号、测试 IdP/邮箱和可恢复对象；不爆破验证码、不锁真实账号、不读取他人会话。验证码/扫码/MFA 缺少人工步骤时标受阻，不绕过人工授权。先 `auth_verify_identity` 验 subject/role，并记录匿名对照；持有 Cookie 不等于服务器仍接受登录。

## 专项矩阵

| 边界 | 小预算变体与实际观察 | 必须排除 |
|---|---|---|
| OAuth2 / OIDC / SSO | 精确登记 redirect_uri；正常回调对照缺/错/重放 state、不同浏览器会话 state、错误 nonce、PKCE S256、code 一次消费；只在自有 IdP 与回调域测试 | URL 出现 state 不证明绑定；跳到外域不证明 code/token 泄露；IdP 正常重定向不是应用回调劫持 |
| 密码重置 / OTP | 自有 A/B 账号交叉令牌绑定、用途绑定、过期与一次消费、成功后旧会话失效；缺/错一个参数分别对照 | 成功文本/202、邮件发送不证明已改密码；禁止验证码枚举与批量邮件 |
| MFA | 已完成一因子且未完成二因子的独立会话，直接访问同一个受保护资源；已完成 MFA 正常会话与匿名对照 | 默认登录页/静态首页不是高保证资源；备用码是显式认证方式而非绕过 |
| Session 固定 | 自有匿名会话 S0 → 登录 → 服务器是否轮换；另一个干净上下文持旧 S0 请求私有资源 | Cookie 字符串不变只是信号；要证明旧会话获得同一 subject 的私有数据 |
| 并发 / 注销 / 吊销 | 先建立两个自有独立会话，吊销明确 session_id/全局注销/重置密码后，用旧会话查询；记录撤销生效时间窗口 | 本地删除 Cookie 不算服务端吊销；区分注销当前会话和承诺全局注销，禁无限轮询 |
| CSRF | 自有异源页面发出浏览器实际可发送的简单请求/表单；受害者自有会话独立读回状态，对照有效/无效 token、Origin/Referer、SameSite | curl 缺 token 成功不证明浏览器能发；CORS 与 CSRF 不等价；不要禁用浏览器安全策略 |
| CORS | 自有不可信 origin，带/不带 credentials 在真实浏览器读取 subject 绑定的私有响应，测试 preflight 与实际响应一致性、null origin | ACAO `*` + ACAC true 被浏览器拦；响应头反射不是数据可读证明；公开资源不构成敏感泄露 |

`auditAuthFlowPolicy` 离线输入 callbackUrl（原始 redirect_uri，不是附 code 的最终 URL）、allowedCallbacks 精确名单、authorizationUrl、会话 expectedState/expectedNonce 或 cors 对象。仅输出信号、不回显 URL 令牌，不发送请求，也不代验证 IdP 后端。

`validateAuthBoundary` 检查已收集且脱敏的 baseline/probe/negative，每份含 evidenceRef/complete/status/body；subjectPath、expectedSubject 和 protectedPath/protectedValue 必须落在真实受保护响应上，禁止使用通用 success=true。附 lifecycleRef、lifecycleDescription、sameObjectRef；负对照须明确 401/403 或受保护字段 false。重置/MFA/吊销的实际前置动作和时间关系须由原始证据独立核对，验证器不鉴真调用方叙述。CSRF 另需 browserEvidenceRef 与真实状态读回，单 API 差异只给 SIGNAL。

## 执行与取证

- 网络走现有 `auth_request`/`httpRaw`，每个变体明确 effect、basis；受控写另有 testObject/recovery/maxRequests，总预算含基线、吊销/重置和读回。禁止自动重试、跟跳和将凭证传给未授权回调域。
- 原始证据按任务存储，仅传身份/会话引用，禁止日志记录密码、OTP、code、Cookie、JWT。回调使用无敏感内容随机 canary；不得传真实 code/token 给第三方。
- 验证后恢复密码、MFA、会话策略和测试状态，确认额外会话已注销，保存正常/负对照、生命周期动作、浏览器观察与清理结果。工具最多 CANDIDATE；走 `report_finding` 与独立复核，不宣称自动证实。

离线回归：`node --test apitest/sources/selftest-auth-boundary.mjs`（无网络、无真实身份）。
