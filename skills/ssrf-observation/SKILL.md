---
name: ssrf-observation
description: 先读当前任务消费者、输入和允许的观察设施；使用 api-testing 中实际 schema 取得计划或针对性观察。DNS/HTTP 命中、跟跳和资源渲染分别判断，不直接确认 SSRF。原自
reference_aliases:
  library: ../research-workflow/references/library
---

# ssrf-observation

先读当前任务消费者、输入和允许的观察设施。使用 dnslog_observe(action=status) 检查私有凭据引用，再按实际 schema 申请标签、查询回连或创建跳转。该工具仅访问配置的 HTTPS 观察平台，不向目标发请求、不跟随跳转、不自动重试；创建跳转可能分配临时资源，结果未知时先核对而不是重放。原 .env 只作私有引用，不纳入源码。DNS/HTTP 命中、跟跳和资源渲染分别判断，不直接确认 SSRF；输出 verdict=not_assessed。不能虚构链接或回连，不把元数据地址或本地地址当成任意默认目标。

按需使用 Skill(name=ssrf-observation, reference=library/skills/ssrf-dnslog/SKILL.md) 阅读适配资料，再按其相对目录选择相关章节。资料中的旧路径、工具名、硬编码偏好与全局声明不覆盖当前任务、现有工具 schema 或 LANSU 验证门槛。
