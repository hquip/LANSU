---
name: component-analysis
reference_aliases:
  library: ../research-workflow/references/library
description: 逐个功能分析用途、组件消费者、输入流与可能缺陷，形成带证据和判定条件的验证工作包，交回 Auto 调度。
---

# component-analysis

## 从功能到组件

先从已有页面、路由、正常请求、JS 和业务材料列出真实功能点。对每个功能说明用途、角色、对象与正常流程，再追踪：输入 → 包装/解析/净化 → 组件/服务消费者 → 输出、文件或执行动作 → 下游读者/异步阶段。

组件包括库、框架、中间件、服务、原生工具和自研机制。功能语义可以提出候选，实际 import、调用参数、响应、产物、错误栈或构建材料才支持具体实现判断。记录用途、来源和 observed/inferred/unknown；没有版本也继续分析实现类别、输入可控性与权限边界。

例如，导入功能可涉及表格/XML/压缩解析，预览可涉及浏览器/文档/媒体渲染，远程同步可涉及 HTTP/URL 客户端，搜索可涉及查询构造器和数据库，登录可涉及令牌/会话/认证 SDK。只调查当前功能实际需要的分支，不把这些例子当成固定组件或漏洞清单。

## 形成可验证假设

同时考虑已知组件缺陷、调用参数误用、配置、解析顺序与跨组件信任边界。每条风险绑定到具体功能、输入及消费者，写出：

- 怀疑的机制及违反的业务/权限约束。
- 成立所需版本、配置、身份、对象归属及输入可达性；缺少的条件明确 unknown。
- 当前证据和来源，以及能解释相同现象的正常行为或反证。
- 最小验证动作、可用正常对照、支持或推翻假设的实际观察。
- 给 pentest/worker 的工作包：目标入口、参数位置、前置条件、范围与约束、证据摘录、预期结果和完成条件。

版本、CVE、危险 API 或功能名都不能直接确认漏洞。缺少版本只阻断依赖版本判定的分支，不能因此跳过当前可分析的业务输入流、权限和集成边界。

## 保存并交回 Auto

正式任务中用 research_save_feature 保存每个功能：purpose 为用途，normal_flow 记录组件用途和输入消费链，actors/constraints/sources/unknowns 保留上下文；用 research_save_case 关联 feature_id，记录 hypothesis/expected/observed/next_action，以及已有 fact_ids/command_ids。复用稳定 key，修改前读取真实 version。观察事实走 record_fact；尚未验证的分支保持 open/testing/blocked，不能为了分析收尾伪写成漏洞已确认。

Auto 通过 get_agent_task_analysis 读取该任务的记录清单，再按 record_id 分页读完正文。Auto 把实际分析内容交给验证者，只有记录 ID 或文件路径不算完整交接。组件 Agent 自身不调度新任务。

独立聊天或普通委派没有任务上下文时，不调用任务写入工具；交付 component-analysis.json 和简洁报告，或调用方指定的实际 output_files。每个功能至少包含 purpose、entrypoints、components（用途/来源/置信度）、data_flow、risks（前提/证据/未知/验证办法）、validation_tasks。最终答复同时列出可用摘要、来源、未确定项和工作包。

逐个功能保存阶段结果，避免等全部功能分析完后才一次写入很长的 JSON 或脚本。长材料由 Auto 按功能或小批次交接；保留已完成部分和未读范围，后续从缺口继续。优先写会改变判断的风险与观察，不堆砌所有漏洞分类。模型超时不代表分析已交付，也不能据此宣称任务完成。

默认流程：组件分析 → Auto 收取和规划 → pentest/worker 验证 → Auto 汇总与独立验收。用户只要求分析时，交付工作包即可，不自动发起验证。正式任务与普通文件委派沿用各自真实结果收取机制，未验证风险不能当成已确认漏洞。

按需阅读 library/skills/skill/知识库/feature-component-analysis.md 与 library/skills/component-vulnerability-analysis/SKILL.md。参考资料里的旧字段、工具名和调度方式不是当前接口；以实际加载的 schema 为准。材料分析不新增目标请求，也不扩大授权范围。

读取本技能的参考别名时，使用 Skill(name="component-analysis", reference="library/skills/component-vulnerability-analysis/SKILL.md")；library 前不要再加 references/。当前材料足以完成一个简单功能分析时，无需加载全部参考资料。
