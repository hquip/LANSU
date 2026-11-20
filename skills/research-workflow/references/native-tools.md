# 原生接口与历史依赖

此文件是导入参考库中旧链接的统一落点。SOURCE_MANIFEST.json 的 unavailable_legacy_links 保存当时的链接改写记录，不是当前运行报错列表；标有 native_replacement_available 的条目已有原生替代入口，archived_file 指向原脚本归档。
原文方法可参考，旧 CLI、端口或权限约定不能直接执行，也不能当作当前工具已加载的证明。

| 原概念 | LANSU 入口 |
| --- | --- |
| ledger-write feature/case | research_save_feature / research_save_case |
| 账本摘要与续跑 | research_get_overview（分页）与 research_get_item |
| feeds / chain steps | research_save_chain 的 steps；只引用当前任务 case |
| 业务开通、恢复记录 | research_save_service_change；只记录，实际操作另走现有已授权工具 |
| 研究调度 | add_intent、现有 Worker 与子任务工具，保持任务范围 |
| 事实、资产 | record_fact / insert_assets |
| 漏洞确认 | report_finding → submit_finding_validation → 独立复核 |
| assetx / cehui | Skill(name=asset-intelligence)，实际 MCP 工具 schema |
| ascgo | Skill(name=android-analysis)，android_* 原生工具 |
| capx | 当前启用的 capture_* / capx_* 工具；不能套用旧示例端口 |
| 浏览器 | 当前浏览器 MCP；旧 browser_select_project / CloakBrowser 槽位未因资料导入而实现 |
| apitest | Skill(name=api-testing)，源码内置的实际 MCP schema；候选结果仍需独立复核 |
| 自建 DNSLog | dnslog_observe，私有凭据引用，固定 HTTPS API，不访问目标、不自动重试；回连仍待复核 |
| 报告 | 既有 Reporter 更新报告后使用 export_finding_docx；只接受当前任务已证实、版本有效的报告与本地图片 |
| 报告模板 | research_get_report_template 读取唯一固定模板；prepare_report_template 准备任务内上游资源，export_finding_docx 按实际 template.docx 样式导出 |

Feature: title/state/purpose/normal_flow，可加 actors/constraints/sources/unknowns/next_action。
Case: title/state/feature_id/hypothesis/expected，可加 intent_id/observed/fact_ids/finding_id/blocker/resume_condition。
Chain: title/state/steps，每步 case_id/provides/consumer；缺口放 unknowns/next_action。
Service change: title/state/action/destination/side_effect/rollback_plan，可加 command_ids/observed/cleanup_due_at。关闭需实际 command_ids/observed、cleanup_status=closed、remaining_billing=no；业务恢复与费用状态须实际核对。
来源目前用 sources 字符串记录非敏感出处；事实和漏洞使用当前任务 ID，不能引用关联任务来写入。
所有状态和描述都须有依据；记录操作结果不意味着自动验证了供应商终态。

离线签名和回环夹具已迁入 research/ 的 Go 源码，通过当前 LANSU -research-helper=sign 或 -research-helper=race-fixture 调用，不启动主应用。签名私钥使用 LANSU_SIGNING_ 环境引用，不回显私钥；示例格式不能代替目标协议分析。
回环夹具只允许字面量回环 HTTP、1..16 次普通并发，不是线上测试器或 HTTP/2 单包攻击实现。
原脚本通过 -extract-research-sources 可导出供维护；未经单独适配的归档脚本不会自动执行。
