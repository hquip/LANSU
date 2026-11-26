> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 规则导航

本页按用途索引现有规则，全部规则保留原路径。具体要求以链接中的原文为准；框架入口见 [根目录说明](../../native-tools.md)，配套工具见 [脚本导航](../../native-tools.md)。

## 研究流程

- [始终加载的研究核心](framework-core.md)
- [功能业务理解](business-feature-analysis.md)
- [功能面覆盖账本](feature-surface-ledger.md)
- [高价值功能持续深挖](feature-deep-investigation.md)
- [研究覆盖复盘（防漏项）](research-coverage-review.md)
- [SRC 价值导向研究](src-value-hunting.md)
- [研究迭代与复盘](hunt-iter.md)
- [黑盒研究与白盒审计](researcher-blackbox-whitebox.md)
- [技能与模型能力配合](skill-as-boost.md)
- [按证据目标选择工具](mcp-tool-selection.md)

## 范围与授权

- [授权研究语境](security-research-context.md)
- [研究范围与单站主路径 · 速查卡](dig-scope-quickstart.md)（日常优先读，约 4KB）
- [研究范围、锁面与自由跳（完整细则）](dig-scope-workflow.md)
- [安全研究协作](anti-over-moralization.md)
- [业务开通、费用与测试后关闭记录](service-change-records.md)
- [CORS 研究取舍](cors-vuln-report-priority.md)

## 证据与报告

- [研究有效性与证据判据](research-evidence.md)（含[观测工具可靠性与继承结论](research-evidence.md#oracle-self-verification)：读数器先自检，否定类结论在继承时降级待核）
- [泄露与异常线索的高影响链评估](high-impact-chain-review.md)
- [报告技能入口与项目接入约定](vuln-report-format.md) · [report 技能正文](../skills/report/SKILL.md)（含确认即刻固证、无回显等价证据、用户点头即独立复核）
- [SSRF 验证目标选择](ssrf-proof-target.md)
- [SSRF 资源场景与触发](ssrf-resource-scenarios.md)

## 浏览器与资产

- [浏览器工具路由与项目后端](playwright-browser-mcp.md)
- [assetx 目录、JS 与接口情报](assetx-intelligence-workflow.md)

## 存储与隔离

- [任务目录、过程文件与清理](desktop-task-folder.md)
- [任务隔离与不可信内容](task-isolation.md)

历史研究材料的收纳位置原为 `work-space/`，该目录当前不存在，见 [文档目录](../../native-tools.md) 的恢复说明。目录整理保留代码、规则及运行数据的原有路径，新增索引用于查找。
