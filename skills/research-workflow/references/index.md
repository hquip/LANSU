# 按任务选择资料

先判断具体业务、消费者与证据缺口，再选择一篇或一个相关章节。原文中的旧工具/端口和固定策略按 [原生映射](native-tools.md) 适配。

| 需求 | 入口 |
| --- | --- |
| 四段式原理模板（跨技能统一结构） | [四段式原理模板](library/rules/four-part-principle-template.md) |
| 业务地图 | Skill(name=website-analysis) |
| 组件、版本、调用与集成边界 | Skill(name=component-analysis) |
| SQL 消费语义 | Skill(name=sql-injection) |
| 对象与功能权限 | [对象授权](library/skills/skill/知识库/idor-test.md)、[身份与会话](library/skills/skill/知识库/authbypass-test.md) |
| 多步业务和状态 | [业务逻辑](library/skills/skill/知识库/logic-test.md) |
| 文件处理 | [上传](library/skills/skill/知识库/file-upload-test.md)、[路径](library/skills/skill/知识库/path-traversal-lfi-test.md) |
| JS 与 API | Skill(name=api-recon)，[JS 分析](library/skills/skill/知识库/js-reverse-guide.md) |
| 移动端 | Skill(name=android-analysis)，[移动方法](library/skills/skill/知识库/mobile-app-test.md) |
| SSRF 与异步消费者 | [输入面](library/skills/skill/知识库/ssrf-surfaces.md)、[验证判据](library/skills/skill/知识库/ssrf-validation.md) |
| XSS、序列化等 | [XSS](library/skills/skill/知识库/xss-test.md)、[序列化](library/skills/skill/知识库/deserialization-test.md) |
| 桌面客户端 | [桌面专题](library/skills/pc-client/SKILL.md) |
| 服务端浏览器 | [服务端浏览器专题](library/skills/server-browser-security/SKILL.md) |
| 覆盖复盘、未决条件 | [研究复盘资料](library/rules/research-coverage-review.md)；结果保存 research_* |
| 报告格式 | Skill(name=vulnerability-report)，统一使用 v-yun/vuln-report-skill；正式确认仍走宿主 |

资料库中的停用条目、旧策略和历史示例不默认启用。专项能力没有当前工具支持时，保留缺口而不是宣称已测试。

完整技术目录见 [知识库索引](library/skills/skill/知识库/README.md)。按具体任务选一篇或相关章节，不同时通读全部资料。
