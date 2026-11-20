# 运行时能力与接入

以下能力在本地模块 `xbai` 中实现，不增加外部 Norma 模块依赖。

| 能力 | 实现与入口 |
| --- | --- |
| 并发工具 | `harness.executeBatch`、`tool.ConcurrencyTool`、`HostTool.ConcurrencySafe` |
| 技能压缩保护 | `StandingInstructionTool`，成功载入后固定正文，恢复时从完整记录重建 |
| 大输出 | `tool.OutputStore`、`read_tool_output`，私有落盘、分页、幂等保存 |
| 子任务协调 | `subagent_parallel`、`subagent.Coordinator.Run`，有界并发和有序结果 |
| 独立子会话 | `transcript.Store`，父子 ID、模型请求、用量、消息检查点和结束状态 |
| 共享预算 | `harness.Budget`，父子与辅助摘要共享调用数、总 Token 和任务期限 |
| 生命周期 | `hook.Hooks` 的 Session/Subagent Start/End、UserPromptSubmit、模型/工具前后、ToolFailure 及 Stop |
| Token 压缩 | 模型窗口、输出预留、工具 Schema、图片及真实输入用量校准；摘要三次失败后熔断 |
| 结构化问答 | `ask_user`、`tool.AskUserFunc`、`embedded.Params.AskUser` |

## 配置

```yaml
llm:
  max_concurrency: 2
  context_window_tokens: 0
runtime:
  subagents: true
  max_parallel_subagents: 3
  max_model_calls: 200
  max_total_tokens: 0
  task_timeout_seconds: 1800
```

`context_window_tokens: 0` 从离线模型目录推断；目录未识别的模型保持字符预算，可显式填写窗口。
工具并发上限最多 16，子任务并发上限最多 8。共享任务期限最多 7 天；预算值 0 表示关闭该限制。
环境变量：`AGENT_MAX_PARALLEL_SUBAGENTS`、`AGENT_MAX_MODEL_CALLS`、`AGENT_MAX_TOTAL_TOKENS`、
`AGENT_TASK_TIMEOUT_SECONDS`、`AGENT_CONTEXT_WINDOW_TOKENS`。

Token 限制使用供应商报告的用量，并阻止后续模型请求和工具操作。并发中已发出的请求可能在限制达到后
返回用量，因此不是供应商账单的精确预扣上限。模型调用预算包含失败重试与模型摘要。
引擎返回的调用数、用量和工具统计包含本轮父子任务与辅助摘要；顺序复用预算时按本轮增量统计，避免重复记账。
每个子任务仍受宿主步数上限和递归深度限制。截止时间通过 context 传播；自定义 Provider、工具与用户回调
必须遵守传入的 context。

## 并发和授权

完整模型输出先通过整批工具预检，再调度连续的安全读取组。按模型调用顺序提交结果和会话检查点。
只读副作用不自动等于并发安全；扩展须显式实现 `IsConcurrencySafe(string) bool`。
原生 HTTP GET、HTTP 分析、工作区列举/读取/文本检索及输出分页已声明安全。
SDK 的 `embedded.HostTool.ConcurrencySafe` 默认 false。

实际执行前重新检查可见性、Scope、主动授权和审批后的参数。写操作、未知操作与未声明安全的工具
使用共享互斥边界；子任务与父任务共享该边界。委派包装器不占用边界，具体子工具独立受控。
严格角色白名单不会被新工具扩大；预设可显式选入 `read_tool_output`、`ask_user`、
`subagent_run` 或 `subagent_parallel`。未提供的宿主问答能力和关闭的子任务仍不可选用。

## 技能与输出

技能正文只从实现 `StandingInstructionTool` 的成功载入结果提取，网络响应不能自行成为技能指令。
正文在压缩后原样注入，恢复时按当前可用工具重建。固定正文最多占上下文字符预算的一半，超过时明确失败，
不悄悄裁剪指令。Scope、审批和用户任务继续优先。

大输出保存在 `.agent/data/tool_outputs/<session-id>/<output-id>.txt`，使用随机 ID 和用户私有目录。
先按现有敏感信息规则脱敏；常见模式之外的任意秘密不保证可识别。单个输出最多 16 MiB，读取单页最多
16,000 字节，并按模型工具结果预算进一步缩小。模型只获得输出 ID、摘要和分页位置。
路径、symlink 和跨任务访问受到限制。恢复到新会话时，后端保存并继承原会话输出命名空间；最多 128 层。
严格角色未允许输出读取时使用原有截断方式，不返回不可读取的引用。

## 子会话与恢复

审计文件位于 `.agent/data/transcripts/session-<id>.jsonl`，主会话原 JSON 恢复格式继续保留。
子任务独立保存 parent ID、名称、成功/失败、完整消息增量、实际模型请求视图和用量。
审计省略图片正文，避免重复存储大体积附件；主会话附件仍由原会话存储负责。
模型可通过 `subagent_run` 的 `session_id` 恢复此前子任务，只允许当前父会话拥有的记录，
同一 Store 中同一子会话并发恢复会被拒绝。每个子任务的 Scope 由宿主继承，模型参数不能扩大它。
`subagent_parallel` 接收最多 16 个独立目标，取消后停止启动新目标并等待已启动任务遵守取消。

## 生命周期和问答

通过 `embedded.Params.Hooks` 或 `agentcore.Request.Hooks` 接入生命周期回调。
Stop 可返回需要补充的检查和上下文；继续执行仍受原预算限制，最终覆盖 Gate 不会被跳过。
模型摘要也进入预算、模型 Hook 和 Trace。工具/事件回调分别串行调用；宿主若跨回调类别共享可变状态，
应自行同步，并避免在回调内同步重入同一个运行器。

```go
params.AskUser = func(ctx context.Context, q tool.Question) (tool.Answer, error) {
    // 显示宿主对话框，并等待用户回答；取消时返回 ctx.Err()。
    return tool.Answer{Text: "用户输入"}, nil
}
```

CLI 交互模式支持选项编号或文本，Esc/Ctrl+C 可中断提示；提示期间暂停运行键盘监听。
JSON/非交互任务不自动等待 stdin，需要显式宿主回调。问答用于缺失信息或业务决策，不修改 Scope 或主动授权。

## 验证

```powershell
go test ./...
go test -race ./harness ./subagent ./tool ./transcript ./agentcore ./embedded
go vet ./...
```

回归覆盖并行读取/写入屏障、有序结果、技能压缩与恢复、共享预算、超时、私有输出跨会话恢复、
审计脱敏和父子隔离、严格白名单以及桌面结构化问答。
