# 依赖调度、全树资源池与任务验收

本轮实现位于 dispatch、acceptance、subagent、taskqueue；抓包不在范围内。

## 调度范围与默认值

```yaml
runtime:
  max_active_agents: 3
  max_agent_nodes: 64
  max_model_concurrency: 3
  model_endpoint_concurrency: 2
  model_requests_per_minute: 0
  max_parallel_subagents: 3
  subagent_max_depth: 2
  subagent_workspace: isolated
  acceptance_checks: {}
```

执行名额由一棵 Agent 树共享，不再随每次并行委托增加。等待子任务的父 Agent 临时释放执行名额，子任务结束后重新排队取得名额。最大节点数限制的是累计准入次数，包含失败与重试；不是只限制当前叶子数。

模型名额涵盖主任务、子任务、摘要和内置路由调用。原生模型 HTTP 请求另受“端点＋凭据”并发与请求间隔约束；凭据用于内存散列分桶，不写入状态文件。RPM=0 关闭间隔限制。不同 CLI 进程和不同根任务的池不共享；这是单进程、单树资源控制，不是分布式全机配额。

独立工作区的受约束文件工具使用各自的读写锁；同一工作区仍互斥，审批、hooks、共享状态工具继续走公共边界。合并锁属于目标父工作区。CPU/硬内存等限制继续由 sandbox 实现。

## 子任务依赖图

subagent_parallel 增加 id、depends_on、priority、max_attempts、acceptance、failure_policy。原有独立批次仍支持，但没有验收条件的结果标记 finished_unverified。

```json
{
  "failure_policy": "continue",
  "tasks": [
    {
      "id": "analyze",
      "goal": "分析输入，返回包含 analysis_ready 的结果",
      "role": "researcher",
      "acceptance": {"output_contains": "analysis_ready"}
    },
    {
      "id": "repair",
      "goal": "根据分析修复代码，写入 result.json",
      "depends_on": ["analyze"],
      "role": "worker",
      "acceptance": {"files": [{"path": "result.json", "json_equals": {"ok": true}}]}
    }
  ]
}
```

整批预检拒绝重复 ID、未知依赖和环。有依赖边的批次要求每个节点声明验收。只有前置节点完成并通过声明条件，后继才就绪。前置输出作为有界、不受信任的参考数据传入，不改变权限或 Scope。优先级只影响同时就绪的节点，不允许越过依赖。

图批次仍最多 16 项；累计并发和节点准入受共享树池约束。每个尝试有自己的真实 Agent ID，记录 graph_id、task_id、retry_of 和依赖标签，便于区分逻辑任务与重试。

## 持久队列工作流

```powershell
.\x-bai.exe tasks add --expect-file result.json '完成这个文件任务'
.\x-bai.exe tasks add --depends-on PREDECESSOR_ID --acceptance contract.json --priority 10 '执行后续任务'
.\x-bai.exe tasks submit workflow.json
.\x-bai.exe tasks work --limit 20 --failure-policy continue
.\x-bai.exe tasks show TASK_ID
.\x-bai.exe tasks verify TASK_ID --acceptance contract.json
```

workflow.json 为 {"tasks":[...]}，每项包含 id、goal、depends_on、priority、max_attempts、acceptance。所有节点继承命令行操作者选定的工作区、Scope、配置和审批模式；工作流文件不能扩充权限。批次在全部任务文件写好后提交发布标记，未提交的批次不会执行。

队列按“依赖已验收 → 优先级 → 创建时间”挑选任务，跨进程运行锁避免同一任务重复启动。若竞争名额失败，worker 会重新选取；没有静默接管仍在运行的任务。work 仍是用户启动的、有次数上限的消费者，不是驻留后台服务。

新版状态：

| 状态 | 含义 |
| --- | --- |
| queued | 待依赖或待执行 |
| running / pause_requested / paused | 执行或暂停流程 |
| retry_wait | 允许安全重试，等待退避 |
| finished_unverified | 执行结束，未声明或未取得独立验收 |
| completed | 声明条件已通过 |
| failed | 执行或验收失败 |
| blocked | 前置任务未通过验收 |
| needs_review | 副作用结果未知，须核对 |

旧调用未提供验收时，不再仅凭无错误结束标记为已验收。已有产物可通过 tasks verify 独立核验后释放后继；依赖被阻塞的任务在修复前置后需 resume。

## 验收契约

```json
{
  "files": [
    {"path":"result.json","non_empty":true,"json_equals":{"ok":true}},
    {"path":"README.md","contains":"Usage"}
  ],
  "checks": ["unit"],
  "output_contains": "report_ready"
}
```

文件必须位于指定工作区，通过受约束目录句柄打开；单文件最多 2 MiB。支持存在、非空、包含文本、JSON 精确值，以及输出文本/结构化值条件。检查依据真实内容，不读取模型自报的“通过”布尔值。

命名测试只能来自宿主配置的 argv，模型只能引用名字：

```yaml
runtime:
  acceptance_checks:
    unit:
      argv: [go, test, ./...]
      timeout_seconds: 120
```

CLI 命名测试要求配置 sandbox，继续经过审批、hooks、planning 和副作用日志。只读角色或不允许执行工具的角色不能借验收启动测试。测试结果依据进程退出码和超时标志；每次验证使用新调用身份，避免修复后错误重放旧测试结果。用户提供的自定义 SDK check runner 属于可信宿主代码。

子工作区先验收，再申请合并；顶层任务在模型运行期间验收，使暂停/取消能覆盖测试阶段。条件通过只证明契约满足，不等于证明任务语义或漏洞真实性；仅检查输出关键词的契约尤其弱，重要任务应由用户/宿主定义产物与测试条件。

## 失败与重试

continue 保留独立任务执行；失败节点的后继跳过/阻塞。fail_fast 停止派发，并请求取消同批仍在运行的子任务。顶层 worker 可继续处理独立任务，最后以聚合错误返回，避免隐藏失败。

max_attempts 默认 1，最多 3。仅 transient 或 acceptance_failed 且没有副作用准入的原生子任务可自动重试。持久队列只有无副作用日志的尝试可退避重试。写入、执行、网络、委托等行为会保守限制重试；鉴权、配置、取消和 needs_review 不自动重做。worker 的 --limit 统计尝试数，限制到达后剩余 retry_wait 留待下一次 work。

未知结果继续使用 tasks reconcile 核对。取消和失败不承诺撤销已完成写入、远端请求或已合并变更；独立工作区保留供检查和显式回滚。

## 状态与单独取消

```powershell
.\x-bai.exe agents list
.\x-bai.exe agents list --root-session ROOT_ID
.\x-bai.exe agents show AGENT_ID
.\x-bai.exe agents cancel AGENT_ID
```

模型可使用 subagent_start、subagent_status、subagent_wait、subagent_cancel。start 返回子 Agent ID；父任务须等待或取消并检查结果后再结束。控制工具只允许查看当前节点及其后代，取消不能指向祖先或其他根任务。宿主的严格工具允许列表仍生效，不自动补权。

状态文件在运行数据目录 agents/，包含父子关系、阶段、最后工具、修改文件、调用数、usage、可计算的费用、验收证据、错误和时间。费用未配置时为未知，不伪报免费。阶段可区分 waiting_slot、waiting_model、waiting_provider、waiting_children、tool、accepting 等。CLI 提供 JSON 查询，本轮没有新增网页面板。

取消使用带执行代号的请求文件，旧取消请求不会误杀同 ID 的新执行。原生模型/前台进程通过上下文取消，当前用户进程中归属该 Agent 的原生后台 shell 也会停止；子孙上下文继承取消。第三方自定义 Provider/工具必须遵守取消约定，远端已发生的副作用需要另行核对。进程崩溃后状态快照可能仍显示旧运行阶段，恢复应使用任务运行锁和 recover，而非根据界面推断接管。

## 验证

新增确定性测试覆盖：单名额三层委托无死锁、全树/模型/端点峰值限制、定向取消与旧代号隔离、独立目录并行写与同目录互斥、依赖顺序/优先级/环预检、安全重试/未知结果不重试、真实产物验收、持久工作流发布、失败后继续独立任务、异步启动→等待→验收→合并。

这些调度测试使用本地模型桩与 HTTP 服务验证状态和并发，不把小样本计时当作性能排名或真实模型能力证明。
