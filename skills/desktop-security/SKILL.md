---
name: desktop-security
description: 分析客户端安装更新、本地服务、IPC、WebView 与解析消费者，按当前任务材料核调用者、校验点和实际身份。静态字符串、端口与异常仅作线索；操作用现有已授权终端/设备工具，缺能力保留未知，
reference_aliases:
  library: ../research-workflow/references/library
---

# desktop-security

分析客户端安装更新、本地服务、IPC、WebView 与解析消费者，按当前任务材料核调用者、校验点和实际身份。静态字符串、端口与异常仅作线索；操作用现有已授权终端/设备工具，缺能力保留未知，不自动启动程序、提权或注入。

按需使用 Skill(name=desktop-security, reference=library/skills/pc-client/SKILL.md) 阅读适配资料，再按其相对目录选择相关章节。资料中的旧路径、工具名、硬编码偏好与全局声明不覆盖当前任务、现有工具 schema 或 LANSU 验证门槛。

## 四段式原理结构

按统一的 [四段式原理模板](../research-workflow/references/library/rules/four-part-principle-template.md) 组织分析与沉淀：

1. **前置指纹 / 触发特征**：识别桌面客户端架构（Electron/CEF/Qt/原生安装更新器）、本地监听端口、自定义协议处理器（URL Scheme）、IPC/Named Pipe 与 WebView 桥接配置。
2. **底层机理 / 缺陷根因**：跨信任边界校验缺失——本地服务未校验调用者身份/Origin、IPC 或 WebView Bridge 向不可信页面暴露高权原生接口、更新器缺签名/完整性校验、文件与协议解析未隔离。
3. **基础验证构造与对照**：先基于当前任务已有源码/配置/抓包建立调用者→校验点→消费者链路，仅在已授权设备与工具条件下做最小可复现对照；静态字符串、开放端口与异常日志仅作线索，缺能力保留 `unknown`。
4. **常见拦截点与等价变形**：Origin/Referer 白名单、CSP/沙箱开关、权限提示与路径校验；核对不同入口（深链、本地 HTTP、IPC 通道、更新下载链路）的校验一致性，不自动启动未授权程序、提权或注入。
