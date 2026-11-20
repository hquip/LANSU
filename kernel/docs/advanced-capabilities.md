# 增强能力与固定任务评测

八项能力均在本地模块 xbai 中实现。规划审批、进程内存限制、网页研究及原生范围归档可显式配置；默认不启用这些额外工作流。

## 规划与执行

```yaml
runtime:
  planning_enabled: true
  start_in_plan: true
```

`enter_plan_mode` 进入被动只读；`exit_plan_mode` 提交具体方案并等待显式审批。
缺少处理器、拒绝或取消均不退出，不因 approval=auto 自动批准。桌面使用 `Params.PlanApprove`，CLI 交互模式使用结构化确认。
模式变化即时保存到私有 planning/<session>/planning.json，并进入会话快照；恢复保留未批准状态。
工具执行前再次检查，审批不修改 Scope、active_allowed、角色或操作审批。只有规划时结果含 planning=true 和文字前缀。
模式只限制后续工具调用，不回滚或暂停此前授权的后台操作；与 plan/ 中的覆盖 Gate 是不同职责。

## 子 Agent 角色

`subagent_run.role` 与 `subagent_parallel.tasks[].role` 支持 worker、auditor、researcher、reviewer 和宿主配置角色。
后三个内置角色保持只读，修改提示词不会取消只读属性。角色工具与父工具取交集，限制和预算约束更深层委派。

```yaml
runtime:
  subagent_roles:
    triage:
      prompt: Read evidence and report exact references.
      readonly: true
      tools: [workspace_read_file, workspace_search_text]
      max_steps: 8
      max_model_calls: 6
```

未知角色明确失败。宿主 BeforeTool 返回新 context 时仍保留可信运行身份、取消、共享预算与继承限制。

## Skill 解锁工具

Skill frontmatter 的 mcps 服务名、unlock_tools 精确名称可关联已挂载 MCP 工具；宿主也可显式配置：

```yaml
runtime:
  skill_tool_gates:
    evidence_query: [evidence-reader]
```

桌面可用 Params.SkillToolGates。成功加载当前可用 Skill 后才解锁，恢复时重建身份。
解锁不启动服务器、不添加注册表外工具，实时可见性、角色、Scope、主动授权和审批继续生效。

## 输出截断恢复

`output_recovery_turns` 默认 2，最大 4。仅对没有工具调用、明确因 Token 上限截断的文本续写。
续写阶段不提供工具，文本合并为最终报告，每次调用计入原有步数和共享预算。
安全拦截与网络断流不作为正常续写；不完整工具批次仍整体拒绝，不执行部分参数或重复副作用。

## 进程限制与后台通知

`process_memory_mb: 0` 关闭。Windows 在恢复子进程前设置 Job Object 的整组提交内存限制，无法建立限额时拒绝启动。
Linux 周期检查进程组 RSS，并用 PSS 确认后终止超限组，存在采样间隔内短暂超量；其他系统不伪装支持。
前台命令、后台 Shell 与本地 executable 工具统一使用进程树管理。进程组不是操作系统沙箱，主动脱离组的程序不在 Linux 采样保证内。
full 档新增 monitor，复用 shell_session_start/read/stop。完成状态按调用会话隔离，在下一模型轮注入一次。
队列保留最新 256 条；长驻后台任务需显式停止，Agent 期限不会自动撤销此前授权的长驻会话。

## 网页研究

```yaml
web:
  enabled: true
  search_provider: brave
  api_key_env: BRAVE_API_KEY
  proxy: ""
  ca_cert: ""
  allow_private: false
```

web_search 支持 Brave/Tavily；web_fetch 去除 script/style 并提取正文和链接。默认关闭，属于公共资料研究，不扩大渗透目标 Scope。
默认阻止私有、本地和保留地址，直连在拨号时再次检查，重定向重新验证；配置代理属于受信任出口，代理端解析和路由由管理员约束。
密钥只从环境变量读取，搜索不向其他源重定向凭据。CA 加入独立客户端信任池，保持 TLS 验证。
请求、重定向、正文和结果数量有界。allow_private 仅供操作员明确授权的内部资料服务或测试。
接口核对：[Brave GET 与订阅头](https://api-dashboard.search.brave.com/app/documentation/web-search/get-started)、[Tavily POST 与 Bearer](https://docs.tavily.com/documentation/api-reference/endpoint/search)。

## xbai 范围归档

设置 `runtime.context_backend: adaptive`（旧 `noa` 值为兼容别名），默认仍是 summary。
原生 contextview 范围归档只改变供应商请求视图，完整历史保留。compress_context 先归档，再提交摘要状态。
read_context_archive/read_context_message 按块 ID 或消息引用分页读取，不接受任意路径。
系统、原始目标、图片、近期消息及完整工具交换受到保护；状态、原文保存在 context/<session>/，同一会话可恢复。
另起会话从完整历史建立新视图。显式角色须允许三个上下文工具，且需要私有存储目录。
紧急视图可略去较旧正文并提供引用；受保护内容无法容纳时明确失败。原生 /compact 不修改范围归档会话，使用 compress_context。
该后端默认关闭，应先用受控长任务比较保真度和开销。旧源码的来源、Apache-2.0 与 MIT 历史通知均保留。

## 固定任务评测

```powershell
go run ./cmd/xbai-eval -output tmp/eval-summary.json
go run ./cmd/xbai-eval -context-backend adaptive -output tmp/eval-adaptive.json
go run ./cmd/xbai-eval -live -config <trusted-config.yaml> -output eval-live.json
```

默认 offline_scripted 不调用真实模型。固定 JSON 文件任务独立验证实际汇总、设置变更与筛选产物，报告完成率、人工问答、模型调用、Token 和耗时。
离线用量为估算，成绩仅证明工程回归；显式 live_model 才使用真实模型及供应商回报用量，可能消耗额度。
文件任务成绩不能代表漏洞发现率。评测仅挂载有限文件工具，不执行模型生成代码或扫描外部目标。
