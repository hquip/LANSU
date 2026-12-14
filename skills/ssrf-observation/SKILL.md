---
name: ssrf-observation
description: 先读当前任务消费者、输入和允许的观察设施；使用 api-testing 中实际 schema 取得计划或针对性观察。DNS/HTTP 命中、跟跳和资源渲染分别判断，不直接确认 SSRF。原自
reference_aliases:
  library: ../research-workflow/references/library
---

# ssrf-observation

先读当前任务消费者、输入和允许的观察设施。使用 dnslog_observe(action=status) 检查私有凭据引用，再按实际 schema 申请标签、查询回连或创建跳转。该工具仅访问配置的 HTTPS 观察平台，不向目标发请求、不跟随跳转、不自动重试；创建跳转可能分配临时资源，结果未知时先核对而不是重放。原 .env 只作私有引用，不纳入源码。DNS/HTTP 命中、跟跳和资源渲染分别判断，不直接确认 SSRF；输出 verdict=not_assessed。不能虚构链接或回连，不把元数据地址或本地地址当成任意默认目标。

按需使用 Skill(name=ssrf-observation, reference=library/skills/ssrf-dnslog/SKILL.md) 阅读适配资料，再按其相对目录选择相关章节。遇到 `localhost`/`127.0.0.1`/私网字面量被黑名单拦、而二跳只读内部服务在本次授权范围内时，读 [黑名单等价变形检测](references/blacklist-bypass.md)（用十进制/十六进制/八进制/缩写/IPv6 映射与重定向链等核对解析一致性；严格在 `URLInScope`/`ExcludedTargets` 内只读，不绕门禁）。资料中的旧路径、工具名、硬编码偏好与全局声明不覆盖当前任务、现有工具 schema 或 LANSU 验证门槛。

## 四段式原理结构

按统一的 [四段式原理模板](../research-workflow/references/library/rules/four-part-principle-template.md) 组织分析与沉淀：

1. **前置指纹 / 触发特征**：识别实际发起服务端出站请求的消费者（URL 拉取、Webhook、导出/渲染、图片代理、SAML/OIDC 发现、包代理或异步回调）、允许协议与目标策略；不把元数据或本地地址当成默认首探。
2. **底层机理 / 缺陷根因**：输入 URL/Host/重定向目标在校验与真实连接之间存在解析差异（DNS 解析时机、3xx 跳转未复检、代理/渲染器子资源加载、协议处理器未白名单）。
3. **基础验证构造与对照**：先读允许的观察设施（优先官方专用靶，其次当前任务配置的 HTTPS 观察平台或受控 OAST 标签），保留正常对照、目标请求与回连记录三份独立证据；DNS/HTTP 命中、跟跳与资源渲染分别判断，不直接确认 SSRF。
4. **常见拦截点与等价变形**：主机白名单、协议限制、重定向禁用、出口代理与私网段过滤；仅在授权范围内验证等价入口（非 URL 字段、异步任务、子资源引用、重定向链路）与解析一致性，不绕过授权范围门禁。
