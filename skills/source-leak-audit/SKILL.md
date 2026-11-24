---
name: source-leak-audit
description: 离线审查已取得的 Git、SourceMap 和小程序源材料，定位敏感文件和脱敏凭据特征。
---

只审查已授权任务中已取得的响应或用户上传的文件。不用此工具发请求、查找缺失对象、绕过授权或解密小程序。

向 `audit_source_leak` 提供 `kind` 和当前运行目录或本任务 `uploads/` 中的 `path`，或提供已有的 Git/SourceMap JSON `content`。Git 清单接受 `head`、`config`、`index`（base64）、`packed_refs`、`refs`（引用名到已提供的内容）和 `objects`（SHA 到 base64 压缩对象）。SourceMap 只分析嵌入的 `sourcesContent`。小程序只接受未加密 wxapkg 文件；加密 PC 包使用已有解密流程。不要把缺失材料当作已恢复材料。

保留来源、SHA-256 和脱敏结论，不复制源码或实际凭据，不访问报告中的内部地址。只有已有证据证明目标暴露该材料时才设置 `exposure_confirmed`；本地上传或发现路径不等同于暴露。工具仅在成立且恢复到敏感材料时登记待验证线索。
