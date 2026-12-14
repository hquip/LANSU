---
name: source-leak-audit
description: 离线审查已取得的 Git、SourceMap 和小程序源材料，定位敏感文件和脱敏凭据特征。
---

只审查已授权任务中已取得的响应或用户上传的文件。不用此工具发请求、查找缺失对象、绕过授权或解密小程序。

向 `audit_source_leak` 提供 `kind` 和当前运行目录或本任务 `uploads/` 中的 `path`，或提供已有的 Git/SourceMap JSON `content`。Git 清单接受 `head`、`config`、`index`（base64）、`packed_refs`、`refs`（引用名到已提供的内容）和 `objects`（SHA 到 base64 压缩对象）。SourceMap 只分析嵌入的 `sourcesContent`。小程序只接受未加密 wxapkg 文件；加密 PC 包使用已有解密流程。不要把缺失材料当作已恢复材料。

保留来源、SHA-256 和脱敏结论，不复制源码或实际凭据，不访问报告中的内部地址。只有已有证据证明目标暴露该材料时才设置 `exposure_confirmed`；本地上传或发现路径不等同于暴露。工具仅在成立且恢复到敏感材料时登记待验证线索。

## 四段式原理结构

按统一的 [四段式原理模板](../research-workflow/references/library/rules/four-part-principle-template.md) 组织分析与沉淀：

1. **前置指纹 / 触发特征**：在已取得的响应或上传材料中识别 `.git/`（`HEAD`/`config`/`index`/`packed-refs`/对象）、前端 `.js.map`（含 `sourcesContent`）或未加密小程序 `wxapkg` 包特征。
2. **底层机理 / 缺陷根因**：构建发布流水线或 Web 服务器配置遗漏忽略规则，将版本控制元数据、调试源码映射或明文业务包随静态资产公开分发，暴露内部路由、业务逻辑或配置凭据。
3. **基础验证构造与对照**：离线调用 `audit_source_leak` 核验可恢复文件清单、SHA-256 与脱敏敏感命中，仅在已有目标暴露证据时设 `exposure_confirmed`；不把缺失对象当作已恢复材料，也不把本地上传路径当线上暴露。
4. **常见拦截点与等价变形**：CDN/WAF 仅拦截 `.git/HEAD` 但未拦截 `.git/config` 或 `.js.map`、空 `sourcesContent` 映射、加密 PC 小程序包；本技能保持纯离线审阅，不主动发请求拉取缺失对象或绕过授权。
