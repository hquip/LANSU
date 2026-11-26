> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 功能面覆盖账本（主动维护，不依赖 hook）

现有接口清单按 path/request 记录，容易漏掉一个功能的多步流程、隐藏入口、异步结果和角色变体。本账本以“用户能完成的功能/状态机”为单位，合并 UI、JS、OpenAPI、抓包、错误回包、异步任务和资产线索。

账本是覆盖审计和下一步队列，不是漏洞结论；`tested` 不等于有洞，`blocked` 不等于安全，报告数量不等于覆盖率。

## 1. 文件与最小结构

新任务在 `{名}_dig/feature-ledger.json` 建立；旧任务可逐步迁移。顶层结构：

```json
{
  "ledger_version": 1,
  "target": {"name": "", "scope": "", "updated_at": ""},
  "sources": [],
  "features": [],
  "cases": [],
  "findings": [],
  "service_changes": []
}
```

首次整理和后续收到材料时，按下方结构在账本中登记 `sources`、`features` 和 `cases`，关联观察结果及证据引用。已有相同用途的 case 时保留其 ID 并补充材料。账本写入器的状态、线索判定、固证和复核命令作用于已登记的 case，可用 `--help` 查看支持的操作。

`service_changes` 是可选的业务开通/变更记录，按 [service-change-records.md](service-change-records.md) 维护。它不增加漏洞数量或覆盖状态；旧账本缺该字段兼容，已有检查器仅在字段存在时复核计费、待恢复与引用。

`chains` 是可选的**跨功能利用链**，用来把多个 case 串成一条攻击路径（泄露 → 越权 → 执行），不再把组合链藏在某个 case 的备注里。旧账本没有该字段时审计形状不变。只经 `bin/research/ledger-write.mjs` 写入：

```powershell
node bin/research/ledger-write.mjs <账本> --task-root <任务根> --task-id <id> add-chain --chain-id chain-1 --goal rce --name "预签名泄露到命令执行"
node bin/research/ledger-write.mjs <账本> --task-root <任务根> --task-id <id> set-chain-step --chain-id chain-1 --step 1 --state candidate --role leak --gap "确认 token 能被下一跳消费"
```

最小记录：

```json
{
  "chain_id": "chain-1",
  "task_id": "与账本一致",
  "name": "这条链要打到什么",
  "goal": "rce",
  "status": "hypothetical",
  "steps": [
    {"step": 1, "state": "proven", "case_ref": "case-leak", "role": "leak", "provides": "预签名 URL"},
    {"step": 2, "state": "candidate", "role": "exec", "gap": "确认 SetupScript 真的执行"}
  ]
}
```

- `goal`：`rce` / `account_takeover` / `privilege_escalation` / `data_exfiltration` / `ssrf_internal` / `auth_bypass` / `info_leak` / `supply_chain` / `other`。
- 链 `status`：`hypothetical` / `partial` / `proven` / `broken`。步骤 `state`：`proven` / `candidate` / `unknown` / `broken`。
- `proven` 步骤必须指向已是 `source-confirmed` 或 `reproduced` 的 case。整链标 `proven` 而还有未证实步骤时，审计记 `chain_proven_with_unproven_steps`，结构不通过。
- 审计不判漏洞。未闭合的链只把**最薄弱的一跳**放进 `unresolved`（`chain-weakest-link`），作为下一观察；空链只提示补第一跳，不算结构失败。`feature-ledger-audit.mjs --summary` 在未指定 `--feature-id` 的第一页把未冻结证据和这一跳放进 `lead_work`，并排在 `next_work` 最前。
- 看到这个 case 的输出能被另一个功能消费时，当场 `set-feed --case-id <id> --provides <交出什么> --consumer <谁消费>`。写入器记下 `feeds`，并在没有链引用该 case 时建一条 hypothetical、第一步为 candidate 的链。审计不从备注猜测；只有 `feeds` 或 `chains` 才进入简报。没有这条链时结构仍可通过，`finding_status` 不变。

每个 `feature` 至少有：

```json
{
  "feature_id": "product.action.object.lifecycle",
  "canonical": {
    "product": "",
    "module": "",
    "action": "",
    "object": "",
    "verb": "",
    "transport": "http|graphql|grpc|ws|local|async",
    "lifecycle_stage": "create|read|update|delete|preview|publish|retry|restore"
  },
  "aliases": [],
  "source_refs": [],
  "entrypoints": [],
  "workflow": {"preconditions": [], "steps": [], "trigger": "", "terminal_states": []},
  "actors_objects": {"caller": "", "owner": "", "expected_allow": [], "expected_deny": []},
  "business_model": {
    "purpose": "",
    "implementation": [],
    "invariants": [],
    "unknowns": []
  },
  "dependencies": [],
  "discovery_status": "candidate",
  "coverage_status": "pending",
  "status_reason": "",
  "blocker": "",
  "recovery_condition": "",
  "next_step": "",
  "last_evidence_at": "",
  "case_refs": [],
  "finding_refs": []
}
```

`discovery_status` 与覆盖状态分开：`unseen/candidate/mapped/duplicate/retired`。新来源引出未测变体或推翻已有前提时，更新业务模型，将受影响的 `tested` feature 回到 `testing`，或拆出待测 variant/feature；已完成 case 的证据保留。重复来源只补引用，不无条件重测。`not_applicable` 只能从已 candidate/mapped 的功能经过 closure_reason 转入。

`case` 记录假设与验证链：`case_id`、`feature_id`、`hypothesis`、`baseline_ref`/`equivalent_ref`、`variant_ref`、`business_result`、`async_terminal`、`actual_effect`、`evidence_refs`、`coverage_status`、`finding_status`、`validation_level`、`blocker`、`recovery`。准备验证时补简要 `rationale`（所对应约束/线索）、`alternative_explanations`、`expected_observation`（支持/反驳/仍不确定）、`next_step`；已有材料用引用，不重复原始报文。

记录 ID 与证据引用保持可解析：顶层 `sources` 每项有 `source_id`、`type`、`ref`（任务内文件或来源 URL），`cases/features/findings` 分别使用 `case_id/feature_id/finding_id`。`source_refs` 可引用 source ID 或带 `source_id` 的对象。来源、case 与可选证据目录的 ID 不重名；`case_refs/finding_refs` 使用对应 ID。

`baseline_ref/equivalent_ref/variant_ref/evidence_refs` 可使用已有 source/case ID、`source:<id>`/`case:<id>`/`evidence:<id>` 或任务根下文件路径（可附 `#` 定位）。单独文件引用不复制报文。可选顶层 `evidence` 使用 `evidence_id/ref`，`reports` 使用 `report_id/finding_id/status/submission_ref/acceptance_ref`。`task_id` 是可选的本任务稳定标签，可写在顶层、target 和关联记录；要机器核对跨任务一致性时明确传入当前标签。不要将凭据当 ID 或标签。

### 线索判定与正式资格

case可逐条增加triage；它承接已有观察事实和原始引用，用于核对显式状态是否一致，不自动理解回包或判断漏洞真假。新线索先保留实际未知，例如：

```json
{
  "triage": {
    "schema": 1,
    "classification": "candidate",
    "reason": "已有响应只是线索，尚无可核对的权限边界和额外能力证据。",
    "constraint": {"status": "unknown"},
    "boundary": {"status": "unknown"},
    "impact": {"status": "unknown"},
    "alternatives": {"status": "unknown"}
  }
}
```

| 字段 | 可用状态 | 明确断言所需记录 |
| --- | --- | --- |
| constraint | supported / unknown | 正常约束依据的rationale和evidence_refs |
| boundary | crossed / not_crossed / unknown | 已观察越界或未越界的rationale和evidence_refs |
| impact | supported / insufficient / unknown | 已证影响或影响不足的rationale和evidence_refs |
| alternatives | ruled_out / supported / unknown | 合理正常解释被排除或获支持的rationale和evidence_refs |

classification区分candidate（待验证）、blocked（依赖条件不足）、normal_function（有正常解释证据）、confirmed_boundary（本次确认链具备材料）、insufficient_impact（影响不足）、excluded（排除项）。reason必须说明当前判断，非unknown的section需理由和可解析引用；excluded还需顶层evidence_refs支持排除依据。真实情况不足以选择明确状态时留unknown；受限原因与恢复条件仍复用case.blocker/recovery_condition/next_step。

`confirmed_boundary` 还必须有独立复核记录，不能由同一轮模型整理的 triage 自己解锁发布支持。格式为 `independent_review:{schema:1,status:"reviewed",reviewer,reviewed_at,conclusion,evidence_refs}`；`reviewer`、时间、结论和原始证据引用都必须可核对。本项目允许 `reviewer:"operator"`：仅当用户明确表示可以成稿/提交后，用 `bin/research/ledger-write.mjs operator-review --operator-confirmed` 写入；AI 不得自填。`status:"rejected"` 或缺失复核只保留历史 candidate/source-confirmed/reproduced 记录，不支持正式发布；这道门只证明“已完成独立复核登记”，不替代平台受理，也不自动判断漏洞真假。

禁止为迎合审计器在任务夹现写 `_ledger_*.py` 改 JSON。状态、triage、`evidence_freeze` 和 operator-review 一律走 `bin/research/ledger-write.mjs`；审计器保持只读。`reproduced`/`source-confirmed` 建议带 `evidence_freeze:{frozen_at,artifacts:[{kind,path}]}`，缺该项时审计只警告不成结构失败。

**方向被推翻必须显式作废，不能靠"新证据覆盖"隐式失效。** 已写入账本、线程必读或交接摘要的错误结论（含错误的功能归属、错误的漏洞类型、错误的攻击路径判断）一旦被证据推翻，必须把原条目改成 `retracted` 状态，并同时写清三件事：被推翻的原结论原文、推翻它的实际证据引用、由此恢复或新增的待办。仅追加一条新结论而原条目保持原样，会让后续续跑、并行的子线程和检查器继续沿旧方向分配时间。`retracted` 区别于 `excluded`：excluded 是"查过且判为非漏洞"，retracted 是"当初的判断本身是错的"。审计遇到仍为旧结论但已有相反证据的条目，应列为不一致并提示作废，不自动改写研究者结论。

常规审计新增triage_review，逐case给出ready/incomplete/inconsistent/unrecorded、supports_publication及固定缺口。ready描述该分类的记录核对状态，不单独表示能正式发布；`confirmed_boundary` 还必须通过独立复核门，必须同时看classification、independent_review和supports_publication。来源必须在明确匹配的任务根内核实，远程URL本身不当作已核材料，重复ID、错任务或不可读引用不提供支持。旧无triage记录保留历史结构统计，并明确unrecorded；不自动把它判为正常功能、无漏洞或已复核。

已确认 case 若同时自述 candidate/blocked/normal_function，应列出矛盾并排除确认支持，保留原始字段供纠正。insufficient_impact 或 excluded 可以保留已经确认的事实状态；不把影响不足强改为 not_reproduced。审计中的 supports_publication 仍表示 confirmed_boundary 及四段 supported/crossed/supported/ruled_out 的材料结构支持。DOCX 成稿与交付按 [report](../skills/report/SKILL.md) 的验证门和受理门执行，审计字段不代替技能评审；原始来源继续留在任务目录。

### 网关 operation、通道与身份

稳定ID重复，或source/case/evidence跨类别ID冲突时，审计不选择第一条相信：全部歧义条目及其引用排除完整支持，原字段、历史状态和关联父功能的未完成项保留。输出counts及记录状态统计按保留的记录条目计，不代表唯一有效发现数量；正常唯一ID输入保持原统计。修复歧义时先核原证据，不由检查器自动改ID、合并或删除记录。

同一个 operation 可以有 BFF、直连网关、H5、客户端或匿名分支，单个请求不能代表其它分支。网关 feature 的结构化入口使用 `entrypoints:[{"operation_id":"service.Staff.query","channel_id":"bff","method":"POST","url":"/api/aggregate"}]`；另一路由另给稳定 `channel_id`。字段来自实际调用/构造证据，未知宿主不猜成已确认 URL。业务语义可写 `canonical.action`，真实 RPC 名优先写 `operation_id`，不藏在 notes 中。

关联 case 写 `request_context:{"operation_id":"service.Staff.query","channel_id":"bff","identity_level":"no_session"}`。`identity_level` 取 `no_session/ordinary_account/business_role/privileged_role/unknown`，必要时附 `identity_ref`、对象来源及角色依据；身份标签不能含 Cookie/token。普通账号已登录但无业务角色的上下文不能称“完全未登录”。同一 operation 的身份/对象/参数包装变体仍分别立 case，按已见线索选择适用组合，不盲发笛卡尔积。

检查器对声明了 operation/channel 入口的动态 tested case 核对精确配对与已知身份；静态 case 可保留 `unknown`。另一通道没有匹配 case 时列为 `operation-channel-without-case`，完整 blocked case 保留具体恢复条件。新字段只在相关功能增量使用，旧账本不自动迁移或覆盖。

静态等价 case 可用 `analysis_result` 描述实际代码/trace观察，不伪造运行结果；`effect=controlled-write` 的已测 case 保存 `recovery` 与 `recovery_refs`。`pending/blocked` 保留下一步和恢复条件，在新身份、对象、工具或终态证据可用时重新调度；host 的“本轮已处理”记录不能抹去这些分支。

纯基线/取证 case 可以暂不填 `hypothesis`，`finding_status` 省略或为 null；没有发现就不创建 finding。阻断的 feature/case 用 `blocker` 写所缺条件、`recovery_condition` 写如何解除阻断；`recovery` 专指已执行变更的恢复方法与证据，两者不是同一字段，未变更时不需恢复证据。

可选 `case_kind` 明示用途：`baseline` 为正常基线，`observation` 为已有材料取证，`security_test` 为验证安全假设。旧记录缺该字段保持兼容，不按名称或正文自动推断。`source-confirmed/reproduced` 必须有非空安全 `hypothesis`，且不能由明示baseline/observation直接支持；填了假设字符串也不改变所声明的基线用途。正常基线/取证在证据完整时仍可作为已完成记录及其它安全case的引用，不算确认发现。字段非法值、确认状态缺假设或与用途冲突时，审计列问题及未决项，保留原记录和证据；用途与假设文本并不自动证明实际越界。

### 业务分析的最小记录

按 [business-feature-analysis.md](business-feature-analysis.md) 理解功能后，将结论写入 `business_model`：

- `purpose`：业务目的与正常结果；角色、对象、前置和状态机复用相邻字段。
- `implementation`：与本次判断有关的输入→消费者→结果链路；每条含 `claim`、`basis`（`observed/inferred/unknown`）和 `evidence_refs`，推测项附简要 `uncertainty` 与 `verify_by`。证据引用可指向已有 source/case 或任务材料。
- `invariants`：应持续成立的权限、归属、状态或业务约束；每条含 `rule`、`basis` 和 `evidence_refs`。尚未确认的预期保持 inferred/unknown。
- `unknowns`：关键 `question` 与 `next_observation`，条件受限时关联依赖。

这是一份可增量补充的分析摘要，不是待填满的表单。刚发现、`discovery_status=candidate` 的功能可先留空；功能进入验证时记录与当前判断相关的内容即可。旧账本兼容：在下次处理该功能时补此字段，不要求全库迁移。分析不改变覆盖状态，假设通过已有 `case_refs` 关联，不额外建一套假设清单。

## 2. 来源合并规则

`source_refs.type` 使用 `UI`、`JS`、`OpenAPI`、`traffic`、`error`、`async`、`asset`；保留文件、行/字段/operation、观察时间和 confidence。来源线索不能自动提升为已测。

合并键按以下顺序归一化：

`product/module + action/object + method/protocol + operation_id/path_template + lifecycle_stage`

query/path 的具体值只作样本，不能用每个 ID 建一个 feature。以下情况必须拆成 variant 或独立 feature：

- 不同角色、租户、对象归属、区域、套餐、设备或认证状态；
- 不同 transport（HTTP/WS/gRPC/local/async）或不同执行者；
- 提交→轮询→worker→回调/结果/下载的异步链；
- 同 path 但不同对象类型、生命周期或权限动作。

同一路由的别名保留在 `aliases`，避免去重时吞掉隐藏路由、region 版本或管理面。

### 功能覆盖按已记录范围说明

显式声明的`entrypoints`应是对象数组；坏集合、空/非法operation标识或缺入口定位不能静默当作没有入口，保留诊断及父功能未完成。普通HTTP入口可用`url/path/path_template`记录，不必伪造RPC名；可选入口自身的`case_refs`记录人工核对的关联。未声明或空数组表示待核；有效非空引用须指向唯一、存在、同feature且在feature.case_refs中的case。非法或歧义关系保留缺口；合法关系只证明已声明关联，pending/blocked仍未完成，也不证明请求内容或漏洞测试通过。独立静态对账同样只接受唯一feature/case ID，歧义及归属冲突进入mapping_issues，不择首计覆盖。

一个case完成不能描述为整个功能所有环节完成。`tested`是原记录中的当前假设状态，交接同时读取`unfinished.features/cases`及未决入口；后续环节尚未记录时，审计无法自动发现它。`workflow.steps/terminal_states`中的文字仅是业务概览，不是逐环节验证证据。

先从已有正常页面、文档、请求或代码材料识别实际存在的入口、角色及生命周期。不同处理者、状态或权限动作按已有合并规则拆feature/variant，引用原source并关联对应case；只有正常观察时保留baseline/observation，有具体安全假设时另记security_test。未取得资料的环节写明未知和所缺来源，不从功能名臆造处理器或漏洞类型，也不为填覆盖表自动生成请求。

例如已有上传流程资料表明“选取与提交→保存与状态处理→预览/获取结果→清理”多个阶段时，仅提交成功不能代替后续阶段的证据。只有实际材料支持的阶段才记录；记录正常效果、身份/对象归属与来源，区分已观察、待核和不适用依据。风险名称列表不能作为已测试证据，也不构成自动多类攻击队列。

### assetx 详情、路径、JS 与变化映射

按 [assetx-intelligence-workflow.md](assetx-intelligence-workflow.md) 将当前 scope 的平台材料接入本账本，而不是只导出域名。资产详情/目录/path/变化用 `type:asset` 保留实际来源引用、所属 scope、观察时间与版本；有 JS 内容或调用点的材料可用 `type:JS` 并保留原 asset 来源。只有 JS URL/列表时仍是待取得内容的候选，不能标为已读源码或已测接口。

详情映射服务/产品与 entrypoint；path 映射真实或待核 method、route/operation、身份和对象；JS 补请求构造、参数/签名、输入消费与下游；changes 关联受影响 feature/case 和待复审差异。通过 `business_model` 记录事实/推测/未知，用既有 `request_context`、基线/变体/结果及 `next_step` 推进验证；新增材料不能被 host 的 covered 或已完成别名吞掉。无足够证据归并时保留 candidate/pending 和具体下一观察，不猜接口存在或业务权限。

映射按单条情报使用稳定、非凭据的 `source_id`，引用导出文件时带对应记录/字段定位；一个 batch 文件已被某 feature 引用，不代表其中全部 path、JS 或 change 都已分析。属于同一功能的记录可共享 feature，独立来源仍可追溯；无法映射的单条材料记录下一观察及依赖，重复/非业务线索给出去重或排除依据。

平台查询/抓取成功、路径数量、risk 标签或空返回不提升 coverage/finding；缺 key、权限、连接或内容用具体 blocker/recovery_condition，只阻断相关来源或验证分支。已保存且未变化的材料直接复用，变化晚于对应 case 的有效证据时复审该分支，未变化的已完成 case 不机械重跑。

取得新导出，或收尾仍有 domain-only、路径/JS分页未核、仅 key-only JS 或单条材料未映射缺口时，可用本端 [assetx-intelligence-plan.mjs](../../native-tools.md) 整理可读下一步，再写回原 feature/case。输入与参数按该工具实际契约；它不执行网络、不判 tested，也不替代现有审计器或成为全部分支的前置。该队列与材料缺口不冒充 `feature-ledger-audit` 已实现的新诊断码。

### SRC SSRF的选靶证据

动态SRC case注明 `weakness_type:"SSRF"`，在 `ssrf_validation` 写 `{src_id, policy_ref, actual_target}`；策略JSON在当前任务内，按 `ssrf-proof-target.md` 保存官方查证来源和状态。backend/client层tested需可选出正确目标且实际地址匹配；未知查询/偏离官方地址不计完整验证。static/local_harness层保留实际验证范围，不伪造成官方SRC证据。旧case不从关键词自动改状态。

资源/文档/媒体场景可增量声明 `investigation.resource_scenario`，字段和支持范围见 [资源场景规则](ssrf-resource-scenarios.md)。声明后下一步计划复用当前任务策略，按真实载体、内部引用、消费者、触发、请求方法与归因补缺；`actual_target` 对应内部被引用目的地，上传载体的获取URL和最终产物URL另记证据。已有HTTP观察在格式/解码失败后仍保留消费者后续队列；缺产物或worker终态不抹掉请求，也不自动闭合漏洞。未声明的旧case沿用原合同。

## 3. 主动遗漏检测

### 高价值功能的下一观察

明确有业务依据的高价值feature可用 `investigation_priority:"high"` 与 `priority_reason`；case可增量用investigation记录下一阶段、请求是否有效/等价、当前失败层与关键尝试，结构和示例见 [持续深挖](feature-deep-investigation.md)。已有business_model.unknowns、request_context、baseline/variant/result/next_step和恢复字段继续复用，不新增第二份攻击账本。

高价值功能第一次安排、重要失败或新观察后运行 `node bin/research/feature-investigation-plan.mjs <账本> --task-root <任务根> --feature-id <id>`；常规账本检查现在总会附兼容旧记录的investigation_plan，`--investigation`仅保留为兼容参数。队列优先处理已有变更的恢复，再指出重建请求、基线、边界、消费者、影响和真实阻断/复审动作。明确声明请求或资源前提未知却声称tested/证伪会提示矛盾；完整旧case不强制迁移。已声明的未解决业务未知不会被一个已完成case吞掉，high只用于优先排序。

离线complete只表示计划/结构检查完成；未决队列不等于任务完成，也不要求当轮清零。两次已记录无信息结果提示换取证路线，不能凭计数确认漏洞或强迫继续无效探针。恢复/消费者取证等已选择的有价值动作应保留。具体收口按有效证据、实际范围及恢复条件，不能按stage位置、fixed payload次数或报告数决定。

### 先从原始材料独立对账

有已保存 JS 时，清单合并及收尾前在框架目录运行（输出保存到任务的过程目录）：

```powershell
node bin/research/static-operation-inventory.mjs --task-root '<已有任务根>' --source-root 'js' --actions '<过程目录>/actions_all.txt' --results '<过程目录>/action_probe_results.json' --ledger '<过程目录>/feature-ledger.json'
node bin/research/feature-ledger-audit.mjs '<任务内新格式账本绝对路径>' --task-root '<已有任务根>' --static-root 'js'
```

`--actions/--results/--ledger` 均可省略；指定时是任务内文件，不读取会话目录。第一个工具支持旧清单与按 operation 为键的结果 JSON，只对账，不迁移旧账本。第二个工具保留原结构检查语义，另加 `discovery_review`；`status=complete` 或退出码 0 只表示结构检查通过，须同时查看 `discovery_review` 与 `unresolved`。

静态盘点使用 Acorn 分词，保留 action/apiKey/RPC 字面量、两字及其它短路径、独立 host 和匿名路由线索的文件/行/偏移；不执行 JS，过滤常见凭据字段与 JWT、URL 查询串，不补发请求。含糊的 apiKey 保留 unknown 而不导出值。变量、模板和 URL 拼接仍需调用点/运行态取证，host/path 片段不自动配成真实通道。`anonymous_hint` 只是名称线索。静态候选含库代码、旧代码及无效分支，不能用候选数声称线上接口数或覆盖率。

默认上限：256 文件、单文件16 MiB、总128 MiB、每类10000候选/未知位置；排除会话、凭据、依赖目录及链接。编码、语法分词、读取或预算不完整会保留 diagnostics，不能当作“没有接口”。没有 JS 的目标使用抓包/schema/源码等现有证据人工对账，记录缺口，不为跑检查器强制下载或阻断独立分支。

该分词器针对标准 JS，不完整支持 JSX/TSX/装饰器等语法；扫描中止时明确 partial，换现有编译 bundle、schema 或等价人工审查补全，不能把诊断清除当作已覆盖。

精确比较集合，不比较条数：`unlisted_operations/unprobed_operations/listed_without_probe/probe_without_list` 分别说明漏录、无结果及两清单差集；结果中存在键只代表已有记录。`unmapped_operations/mapped_without_case` 只认结构化操作标识与关联 case，notes 提到接口不算完成映射。候选需要审查后映射、标重复/非业务依据或保留 pending/blocked；检查器不要求当轮清零。变量、计算属性、动态模块和运行态新增仍可能不在静态盘点中，结合多来源继续发现。

收尾前输出 unresolved 列表：

这些标签提示尚待处理的材料，不要求当轮全部清零。已有原因和具体下一步的 `pending/blocked` 是有效交接；尚无可检验假设时不为消除 `paper-only` 编造 case 或 finding。

1. source candidate 没有 feature 映射：`orphan-source`；
2. UI 动作没有 traffic 或等价静态证据：`ui-uncovered`；
3. JS/OpenAPI operation 没有 case：`paper-only`；
4. 已见 traffic/WS message 没有 feature/case：`traffic-uncovered`；
5. 错误回包暴露 action/field/route 但没有映射：`error-uncovered`；
6. 异步提交没有 worker/status/result/终态：`lifecycle-gap`；
7. asset host/service 没有 entrypoint mapping：`asset-unmapped`；path、JS 与变化的单条映射缺口另按上文保留分析下一步，不凭 batch 来源已引用算完成；
8. 角色/租户/对象/区域/传输/状态变体未测：`variant-gap`；
9. `tested` 按验证层核对：动态 case 应有正常/等价上下文、适用对照、真实业务结果和必要终态；静态 case 应有等价证据及静态分析结果，不要求动态变体或业务终态。缺适用证据与引用时降为 `testing` 或 `blocked`。可靠权限依据下的有效预期拒绝可作为具体假设的负证据，不强求管理员成功基线；
10. blocked 缺具体依赖和恢复条件；not_applicable 没有完成多来源检索依据：状态无效；
11. source 更新晚于 `last_evidence_at`：`stale-review`；
12. 只有报告文件、请求数量、HTTP 200 或接口数，不能增加覆盖状态；
13. 本轮进入验证的功能缺业务分析依据，或结果与模型矛盾却未更新：补关键事实/推测/未知和下一步；写完分析本身仍不算 tested。

## 4. 状态语义

- `pending`：已发现功能，尚未安排验证；
- `testing`：正在收集基线/变体/终态；
- `tested`：本 feature 的当前假设有有效证据，注明验证范围；
- `blocked`：缺账号、对象、会话、沙箱、触发器、工具或观测条件，写恢复条件；
- `not_applicable`：已通过多来源核查，确认目标没有该能力，附依据。

`tested` 必须关联完整 case evidence；`blocked` 必须同时有 `blocker` 与 `recovery_condition`。未发现不等于 not_applicable。

漏洞发现状态仍按 `rules/research-evidence.md` 的 `finding_status`，不与功能覆盖状态合并。旧账本中的 `confirmed` 只作历史状态保留，审计会发出迁移警告，不支持报告；需先按实际证据迁移为 `source-confirmed` 或 `reproduced`，再完成独立复核。

### 阻断分支的续跑

`blocked` 定位到具体 feature/case 和缺少的条件，不按账号数量、host 已处理或同一拒绝回码停止整个功能。复用现有三字段，不另建阻断账本：

- `blocker`：写实际缺少的身份、对象归属、协议、资格、触发器、环境或观测，以及目前观察到的限制；不要只写“没账号/没权限/打不动”。
- `recovery_condition`：写什么事实或条件满足后能继续本分支，不能只写“以后再试”。
- `next_step`：选择一个当前可执行的补证动作、已有独立分支或具体条件恢复动作；可引用原 case/材料。不要求每项都有替代路线，条件仍不可得时说明待恢复项，避免反复发送相同无效请求。

按现场已有材料选择，例如：

| 当前缺口 | 可用时继续的路线 |
|---|---|
| 登录态或合法签名请求缺失 | 恢复真实业务请求及其版本/参数来源；已有源码、schema 或调用 trace 的分析独立进行，不伪造成功基线。 |
| 缺第二账号或管理员 | 先看该假设真正需要的对象归属/角色限制证据；已有单身份受限能力、撤权状态或等价证据可继续。确需另一主体的分支单列受限，不假设账号数量本身证明或否定权限。 |
| 自有对象、租户或业务资格缺失 | 用已有受控对象及限制依据检查可独立验证的边界；没有相应对象就写具体取得条件，不用随机 ID、不存在对象或公开列表代替受保护对象。 |
| 任务仅已受理，缺实际结果 | 查询已有任务的终态、结果归属或消费者证据；不为补结果自动重放有副作用的提交。达到本次观测预算仍未知时保留未完成。 |
| 工具、设备或发行环境不可用 | 先本地排查连接/环境；授权源码与可运行夹具仍按各自层级记录，不能把工具故障记成目标拒绝。 |

恢复条件有新证据满足时回到原 feature/case，补观察后再按证据更新状态。静态根因可以记录 `source-confirmed/static`，生产动态分支仍可 `blocked`；静态文字不能充作 `backend/client/local_harness` 的业务结果。分析、恢复计划或结构检查通过均不增加实际验证覆盖。

### 显式只读复核

带`--task-id`时，实际账本归属须明确匹配；不匹配、内部冲突或身份缺失都保留task-scope未决并排除当前任务完整支持。未给预期标签时task_scope=unchecked，只核已有结构，不证明该账本属于当前任务；原历史状态与记录仍保留。

```powershell
node <框架根>/bin/research/feature-ledger-audit.mjs <任务dig目录>/feature-ledger.json --task-root <任务根>
node <框架根>/bin/research/ledger-write.mjs <任务dig目录>/feature-ledger.json --task-root <任务根> --task-id <账本task_id> freeze-evidence --case-id <id> --http <任务内原请求>
```

有稳定任务标签时追加 `--task-id <当前标签>`。脚本仅核对记录关联、状态结构、本地文件存在性与路径范围、恢复及提交引用；不读取原始证据内容、不发请求、不改账本、不确认漏洞真假。未指定 task-root 的文件、远程 URL 和未指定任务标签的任务归属不能宣称已核验。

退出 0 表示结构复核完成，允许有正确记录的 pending/blocked/未映射来源；退出 2 表示读取失败或结构/证据引用缺口。未完成列表用于下一步调度，不要求清零，不把诊断作为强制探测/成稿或自动停止全部任务的 hook。`dig-audit` 的文件/文本分布提示仍单独保留，不替代这个关联复核。

输出显式区分 `structure_status` 与 `research_status`：`unfinished` 表示仍有已记录工作；`needs_record_review` 表示记录结构需核；`recorded_scope_reviewed` 只说明已记录范围没有列出未决项，仍不证明穷尽。旧 `status` 保留结构语义，不能单独写进“任务已完成”的交接。`completion_summary` 列未决分类与队列数量，常规调用自动接入兼容旧账本的investigation_plan；无需先填priority或新阶段字段。日常续跑可追加 `--summary`，有界展示8条下一步及省略数量，需要具体证据映射时再读完整JSON。

检查结果的 `outcome_summary` 分开统计已有 finding 状态、结构完整 case、报告版本与未完成 case/feature，附对应 ID。`recorded_by_status` 是记录标签；`with_complete_case_records_by_status` 仅表示关联记录结构完整，均不验证漏洞真假。零份报告不等于零候选或所有分支完成。明确的生产者失败/未知/未执行/未终结 outcome，以及精确 unknown/error/timeout/accepted 等结果标签，不算完成；正常业务拒绝可作为负对照。动态层须有真实业务结果，静态分析结果按 static 单独记录。`unresolved` 保留 feature/case ID、阻断原因和下一步；旧 blocked 记录缺 next_step 只提示补交接，不使其变成已测或触发自动探测。host/URL 去重不能删除未完成状态，输出只用于材料复核，不自动请求或重放。

可选`feature.field_evidence`将capx返回的脱敏字段观察引用关联到已确认的功能，包含`scope_key`、`observation_refs`和已有UI/schema字段的`declared`。在`--task-root`和匹配的`--task-id`明确时，常规审计自动只读来源并生成`field_review`，供续跑复核未映射和未观察字段；task/scope/引用不明保留unknown。来源按任务/账号隔离，不能由最近文件、URL相似或相同字段名自动合并功能。格式、预算和存储位置见[字段证据说明](../../native-tools.md)。这项材料对账不提升原outcome_summary或安全覆盖，不产生参数变体和请求。

## 5. 最小交接格式

报告的 `by_status/total` 保留历史记录统计；新增 `with_complete_finding_records_by_status` 仅核关联记录结构支持。`reviewed/submitted/accepted` 关联候选、未复现或证据不完整的发现时列入审计问题与未决项，原标签和稿件保留；candidate草稿仍可记录。实际效果为精确未知/未观测/未执行/未完成标签或仅static却声称reproduced时不计完整支持。source-confirmed/static及有真实执行记录的local_harness/client按实际层级保留，不能由新统计推断漏洞真假、等级或生产影响。

每轮交接只需给：

```text
本轮新增来源：UI/JS/OpenAPI/traffic/error/async/asset
新增 feature：<id>（前置、动作、对象、终态）
业务理解：目的/链路/约束的简要结论（事实与推测、关键未知，引用账本）
已验证：<id>（正常基线、单变量变体、实际结果、证据）
阻断：<id>（具体缺口、恢复条件、当前补证/替代分支或恢复动作）
未决孤儿：orphan/paper-only/traffic-uncovered/lifecycle-gap/variant-gap
下一步：优先处理一个具体缺口，不以重新扫描全部 path 代替
```
