---
name: capture-workflow
description: 在当前任务按实际通道读取或准备 Capx，使用 capture_prepare/capture_task_exchange/capture_device_* 以及当前启用的 capx_*。通
reference_aliases:
  library: ../research-workflow/references/library
---

# capture-workflow

在当前任务按实际通道读取或准备 Capx，使用 capture_prepare/capture_task_exchange/capture_device_* 以及当前启用的 capx_*。通道从当前任务绑定获取，不使用旧示例端口或旧 browser_capture_* 假定。设备或进程由当前操作者明确选择，维持既有权限和恢复约束；候选流量不自动证明归因或漏洞。

按需使用 Skill(name=capture-workflow, reference=library/skills/capx/SKILL.md) 阅读适配资料，再按其相对目录选择相关章节。资料中的旧路径、工具名、硬编码偏好与全局声明不覆盖当前任务、现有工具 schema 或 LANSU 验证门槛。
