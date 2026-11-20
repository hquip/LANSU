# LANSU 报告流程

报告模板统一使用 [v-yun/vuln-report-skill](https://github.com/v-yun/vuln-report-skill)，通过 Skill(name=vulnerability-report) 加载本项目适配说明。其 [上游正文](../skills/report/SKILL.md)、0day.md、template.docx 和侧栏模板均已纳入，固定提交 2a61c05510ba9133cd690226c30d5172b233f3e6。

当前任务的 confirmed 状态与独立复核仍由 LANSU 校验。读 get_finding_traffic 的实际版本、节点与执行证据，再更新同一条 finding 的 Markdown；按固定章节组织 Step 和真实截图。export_finding_docx 使用独立漏洞记录 ID，update_finding_report 使用探索节点 ID。

生成文件保存在当前任务 reports，实际格式使用同目录上游 template.docx 的样式。原始证据继续保留，不迁移到个人桌面，不删除截图、不自动提交。需要本地辅助脚本时先 prepare_report_template 取得任务内资源；它不执行脚本或截图，也不代表已经完成审计。详情读当前 vulnerability-report，其他资料中的旧命令和固定策略不覆盖当前授权与工具 schema。

