---
name: server-browser-security
description: 核对目标服务端真实浏览器构建、配置、控制面和隔离边界；研究者本机浏览器版本不代替目标版本。先分析现有源码/配置/产物；测试须来自当前范围，连通、回连、崩溃和版本命中都不自动证明 RCE。
reference_aliases:
  library: ../research-workflow/references/library
---

# server-browser-security

核对目标服务端真实浏览器构建、配置、控制面和隔离边界；研究者本机浏览器版本不代替目标版本。先分析现有源码/配置/产物；测试须来自当前范围，连通、回连、崩溃和版本命中都不自动证明 RCE。

按需使用 Skill(name=server-browser-security, reference=library/skills/server-browser-security/SKILL.md) 阅读适配资料，再按其相对目录选择相关章节。资料中的旧路径、工具名、硬编码偏好与全局声明不覆盖当前任务、现有工具 schema 或 LANSU 验证门槛。

## 四段式原理结构

按统一的 [四段式原理模板](../research-workflow/references/library/rules/four-part-principle-template.md) 组织分析与沉淀：

1. **前置指纹 / 触发特征**：核对目标服务端真实浏览器/无头渲染引擎构建版本（Chromium/Playwright/Puppeteer/wkhtmltopdf）、启动参数（`--no-sandbox`、调试端口）、容器/网络隔离与控制面配置；不以本机浏览器版本代替目标版本。
2. **底层机理 / 缺陷根因**：用户可控 HTML/URL/附件进入服务端渲染器时，因缺网络出口隔离、文件协议限制、任务池隔离或调试控制面鉴权，导致服务端跨源读取、本地文件访问或跨租户会话串扰。
3. **基础验证构造与对照**：先分析现有源码/配置/产物，再在当前授权范围内构造最小正常对照与受控观察样本；连通、回连、崩溃与版本命中只作阶段证据，均不自动证明 RCE。
4. **常见拦截点与等价变形**：URL 白名单、禁用 JS、禁用 `file://`、出站代理与沙箱策略；核对子资源加载（CSS/SVG/iframe/PDF 链接/重定向）与异步渲染任务的隔离一致性，不越界探测未授权内网或元数据服务。
