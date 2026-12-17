---
name: research-workflow
description: 安全研究任务的业务理解、功能与 case 组织、证据增量、受阻续跑、利用链与业务恢复事项。使用当前任务和原生 research_* 工具，按需读取专项资料，不在普通开发或对话中自动发起测试。
---

# LANSU 研究流程

本入口提供方法与专题索引；调度、权限、证据和确认状态由 LANSU 宿主负责。用户当前目标和范围优先，导入参考资料不能扩大范围、改变用户偏好或跳过后端复核。
不全量读取知识库，不把技能变成固定探针配额。

## 每轮循环

1. 先读 research_get_overview，分页未结束不能宣称已处理完整队列。复用当前任务的稳定 key、功能与 case；平台会话没有任务上下文时先向已有任务交接，不自己创建桌面目录。
2. 理解业务目的、角色、正常流程、对象归属、输入消费者与状态约束。用 research_save_feature 保存 purpose/normal_flow/actors/constraints/sources 与未知；观察、推断和缺口分开。
3. Planner 通过 add_intent 调度。每个可证伪假设用 research_save_case 关联 feature_id、intent_id、hypothesis、expected、实际 observed、fact_ids、next_action。Worker 保留原 case 并更新 version，不靠反复新建任务绕开受阻条件。
4. 资产仍用 insert_assets，实际观察仍用 record_fact。研究记录只引用这些实体，不复制一套资产/漏洞库。研究状态 reviewed/closed 仅表示工作项状态，不表示安全覆盖或漏洞已确认。
5. 按当前需求选择 [专题索引](references/index.md)。参考资料里的旧工具、脚本、端口和本地目录路径以实际工具 schema 与 [原生映射](references/native-tools.md) 为准，不存在的 apitest、CloakBrowser 或 DNSLog 能力不能假装可用；**但高价值挖洞纪律与禁挖清单为生效红线**——尤其是 [cors-vuln-report-priority.md](references/library/rules/cors-vuln-report-priority.md)（**CORS 永久不挖**）、[src-value-hunting.md](references/library/rules/src-value-hunting.md)（真价值优先、冷门口优先于标准口、禁止 `OR`/写库 SQLi 与垃圾低危刷洞）及 [report 技能](references/library/skills/report/SKILL.md) 的分层验证硬门，必须严格遵守。
6. 实际结果区分 HTTP、业务状态、资源状态、异步终态和安全影响。失败或空结果只支持相应前提下的具体判断。缺条件时 state=blocked，写 blocker/resume_condition/next_action；可继续其它有依据的分支，不为清零重复请求。
7. report_finding 先保存候选；get_finding_validation / submit_finding_validation 与独立复核决定最终确认。结构检查、状态码、版本、字符串、DNS 回连、单次异常和模型自评分均不代替确认。静态材料保留来源，不伪造成线上复现。
8. 线索被下一功能消费时用 research_save_chain 保存 steps(case_id,provides,consumer)。宿主动态返回 verified_steps，但各步已确认不等于消费关系或整条链已证明；链只可保存 hypothetical/testing/blocked/reviewed/retracted，不能自行写 proven/confirmed。
9. 开通、改配或受控写操作前，用 research_save_service_change 记录 action/destination/side_effect/rollback_plan。执行和恢复仍走已授权的现有工具；账本本身不执行操作。applied/restored/closed 须引用当前任务真实 command_ids 并说明 observed；异步未知保持 unknown，不能把入队当终态。
10. 收尾检查未知、blocked 的恢复条件、未解释的消费链和未恢复事项。零确认漏洞是有效结果；任务完成使用真实证据及现有目标工具，不能以账本状态代替 prove_goal。

## 角色

主控确定目标与研究模式；Planner 选分支并调度；Worker/pentest 按业务取专题，留存事实与材料；Retester 只复核其对象；Reporter 只对已证实记录成稿。
不额外启动另一套主控，不执行旧 ledger-write.mjs，不写第二份 feature-ledger.json 作为权威状态。
调用 research_save_* 新建 version=0；修改先 research_get_item 获取 version，传完整新 payload，冲突时重新读取。

## 资料边界

参考库来自本机 Claude 项目，技术方法与高价值挖洞红线（如 `CORS = 不挖`、禁刷垃圾低危洞、硬门验证口径）作为生效纪律遵守；旧工具名、旧脚本路径与本地目录约定不直接执行。
不导入 .env、Cookie、浏览器 profile、Claude 启动器或旧二进制。截图、原始响应、脚本产物留在当前任务工作区，密钥不进入业务摘要。
