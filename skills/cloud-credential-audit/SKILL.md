---
name: cloud-credential-audit
description: 离线审查已取得的云凭据材料和导出策略，记录脱敏暴露证据与最小权限风险。
---

只处理当前授权任务已取得的材料。绝不将任何密钥或令牌发送给 STS、IAM、RAM、CAM 或其他供应商控制面；不验证、不重放、不探测、不调用网络。

使用 `analyze_cloud_credentials`。真实材料优先使用当前运行目录或同任务 `uploads/` 内的 `path`，避免将原文放进会话及工具调用记录。输出只保留定位和至多末四位。仅在已有证据证明材料被泄漏时设置 `exposure_confirmed`；凭据格式匹配不说明仍然有效。记录为已耗尽的脱敏证据，不得用于自动复用。

导出策略使用 `policies`：每个条目标注供应商与 identity/resource/boundary/session 类型，并提供原始策略 JSON 对象。每次只评估同一身份的策略集。用 `checks` 提供已经掌握的具体操作和资源；省略时仅判定策略明确列出的敏感授权与资源组合。如果缺乏条件、资源策略主体或附件上下文，保留不确定结论。单条高风险语句或局部 allow 不等同于已证实的提权路径，不自动上报。优先建议撤销暴露凭据、轮换密钥并收窄通配符和权限边界。

## 四段式原理结构

按统一的 [四段式原理模板](../research-workflow/references/library/rules/four-part-principle-template.md) 组织分析与沉淀：

1. **前置指纹 / 触发特征**：在当前任务已取得的源码、配置、前端包或导出策略中识别云厂商凭据模式（AK/SK、STS Token、Service Account）与 IAM/RAM/CAM 策略 JSON。
2. **底层机理 / 缺陷根因**：静态长期密钥硬编码或随制品泄露、策略使用通配符 `Action`/`Resource` 且缺少 `Condition` / Permission Boundary 约束，使同一身份可触达超出最小权限的资源。
3. **基础验证构造与对照**：纯离线调用 `analyze_cloud_credentials`（优先传 `path` 避免原文进上下文），仅在已有泄露实证时设 `exposure_confirmed`，对同一身份策略集结合 `checks` 评估；绝不向 STS/IAM/RAM/CAM 发在线校验请求。
4. **常见拦截点与等价变形**：SCP/Permission Boundary/Session Policy/Explicit Deny 与 `Condition` 约束可能阻断局部 `Allow`；缺上述上下文时保持不确定，不把格式匹配当有效凭据，不将单条高风险语句升级为已证实提权。
