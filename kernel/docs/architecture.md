# x-bai 混合内核与目录设计

公开 SDK 能力可直接导入，私有 CLI 与操作系统实现放入 `internal`。
Go 模块名为 `xbai`；应用使用 `session`、统一消息与原生协议、工具及权限。
旧 host/noa 执行源码和继承的校验器已退役；历史来源见 `THIRD_PARTY_NOTICES.md`。

## 目录

```text
kernel/
├── session/                     应用会话、事件、恢复与子任务组装
├── agentcore/                   高层引擎、会话恢复、工作区、证据存储
├── harness/                     模型工具循环、整批预检、预算与上下文编排
├── compaction/                  独立压缩算法、工作记忆与模型摘要
├── contextview/                 xbai 范围归档、只读原文与保护策略
├── hook/                        生命周期观察与拦截契约
├── llm/                         原生模型协议、图片、消息、用量、缓存
├── tool/                        工具契约、Schema、注册表、HTTP 与待办
│   └── local/                   本地可执行工具协议
├── permission/                  副作用、风险、审批与脱敏
├── scope/                       任务与授权范围数据
├── subagent/                    有界子任务与进程内运行器
├── transcript/                  父子会话的私有 JSONL 审计与模型 Trace
├── plan/                        覆盖计划、人工确认、豁免与 Gate
├── report/                      漏洞指纹、去重、报告及工具绑定
├── mcp/                         MCP 传输
├── mcpbridge/                   MCP 工具与权限适配
├── memory/                      项目记忆
├── skill/                       Skill 索引与按需加载
├── instructions/                项目与用户指引加载
├── review/                      独立审查与反思
├── config/                      配置模型及加载
├── modelcatalog/                离线模型目录
├── modelprofile/                模型运行策略
├── audit/                       Go/Python/JS/TS AST 提取、源到汇检查与 SARIF
├── operation/                   副作用预写日志与不确定结果核对
├── dispatch/                    全树准入、依赖图、子任务状态与定向取消
├── acceptance/                  产物契约与宿主命名验证
├── taskqueue/                   私有持久任务队列与运行锁
├── workspaces/                  子任务源码快照、差异合并与回滚
├── sandbox/                     隔离执行边界（Bubblewrap、WSL、Docker）
├── embedded/                    稳定的桌面 Go API 与宿主适配
├── cmd/x-bai/                   CLI 进程入口
├── examples/custom-tool/        不需密钥和联网的公开 SDK 示例
├── evaluation/                  固定任务与实际产物评测
├── cmd/xbai-eval/               离线或显式 live 评测入口
├── internal/                    私有 CLI、文件系统、进程及进程树
├── skills/                      分发给 Agent 的方法库（不是 Go 包）
├── docs/                        架构与协议说明
├── config.example.yaml
└── go.mod
```

`embedded` 是对外兼容边界，保留导出 API 与导入路径，避免桌面宿主随内部迁移失效。
根目录公开包的声明名与目录一致，如 `agentcore`、`harness`、`permission`。
项目内部部分导入使用旧标识的显式别名，避免路径迁移与业务语义修改混杂。
`.agent` 中的现有会话、计划、Memory、凭据配置与用户工具不迁移、不删除；它是持久化格式兼容边界。

`internal/cli/app.go` 已拆分成入口、执行、配置装配、模型配置、交互、自审、工具命令和证据验证等文件。
证据图按存储、事件导入、HTTP/浏览器/外部证据、查询、比较、质量与导出拆分，仍属同一包，保持内部一致性。

工具协议、注册表、HTTP/报文分析及待办实现在 `tool`，`harness` 通过类型别名保持已有宿主的使用方式。
`hook`、`compaction` 不依赖执行循环；`subagent` 依赖 `harness` 来运行子任务，`agentcore` 负责装配。
新增 SDK 示例只导入公开包，可用 `go run ./examples/custom-tool` 验证；不要创建没有实现的目录来凑能力。

## 真正执行路径

```text
CLI / embedded
  -> 原生模型 Provider（含 Gemini 和图片）
  -> x-bai 完整模型输出与整批调用预检
  -> 工具可见性 -> 主动授权 -> 副作用审批
  -> 本地 tool.Schema 校验 / 工具自身硬拒绝
  -> x-bai 原生工具（保留 Scope）；启用 sandbox 后经隔离 worker 执行
  -> 事件、证据图、完整会话与压缩工作上下文
  -> x-bai 覆盖 Gate 与报告
```

所有工具经同一个本地 `tool.Invoke` 执行入口。
参数 Schema 也在整批预检阶段验证，防止前一个工具先执行、后一个参数才发现无效。
宿主配置了 `PrepareToolArguments` 时，预检只检查批次/JSON 完整性；由宿主补齐默认值后，
再验证执行参数，保留已有“准备参数 → 审批 → 最终检查 → 执行”契约。
SDK 内置校验只覆盖 JSON Schema 的基础子集；高级参数与业务校验仍由各工具实现。
扩展 Call 的 panic 被转换为工具错误。副作用和主动授权由本地 permission 与 scope 统一控制。

扩展实现本地 `tool.Tool` 后用 `Registry.Register` 注册，须显式声明副作用；未声明时保持 unknown。
接入具有网络/执行能力的上游工具时，宿主还必须包装它的具体目标 Scope 检查；不能仅用工具名授予目标访问。

## 按需发现

`runtime.deferred_tools` 为要隐藏 Schema 的精确工具名列表，默认空。
模型看到 `SearchExtraTools` / `ExecuteExtraTool` 后，按需获取和使用 Schema。
发现与执行每次基于当前宿主可见集合重建，不能发现已撤销工具，也不能通过包装器调用非 deferred 工具。
被发现的目标仍进入原有 `runTool`，执行实际副作用审批和 Scope 检查。
辅助工具在每次运行的独立注册表中创建，不覆盖父/子任务共享的原始注册表。

## 预算收尾

`runtime.settlement_turns` 默认 1，允许 0–2。
主循环耗尽步数后，进行有限的无工具模型请求，保存已验证结果、未完成项与证据引用。
模型即使返回工具调用也不执行；仍返回 `ErrMaxSteps`，不触发成功报告或绕过覆盖 Gate。
显式取消不进入收尾。低层 `Runner` / `Engine.Request` 的零值保持旧契约，由 CLI 配置显式启用。
子任务继承宿主指引和配置，其请求的步数上限不能超过宿主给出的子任务上限。

## 范围与后续边界

主程序与 SDK 统一使用 xbai Runner，应用会话由 `session` 组装。
整批预检通过后，显式声明并发安全的工具可有界并行；写入与未知操作互斥。
新增技能正文固定、大输出私有存储、子任务协调与独立记录、共享预算、生命周期 Hook、
Token 感知压缩和结构化问答，详见 [运行时能力](runtime-features.md)。
规划审批、角色预设、技能解锁、续写、内存限制、后台通知、网页研究与可选原生范围归档已接入，
详见 [增强能力](advanced-capabilities.md)。操作系统沙箱与完整 MITM 抓包仍是独立能力。

构建使用本地模块 `xbai`，要求 Go 1.26.3+。`go.mod`/`go.sum` 不再包含 Norma 依赖。
旧源码的历史来源和许可证仍保留在第三方声明；不参与当前运行时构建。
其他常规第三方依赖（Cobra、YAML、Go 扩展包）仍由 Go Modules 管理。
Windows 路径解析集中在 `internal/filesystem`：标准解析器无法遍历可访问的 reparse point 时，
使用只查询属性的 Windows handle 获取最终路径，继续执行原有根目录边界检查。

```powershell
go test ./...
go vet ./...
go build -o x-bai.exe ./cmd/x-bai
```
