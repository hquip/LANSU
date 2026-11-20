# LANSU 内置 xbai 内核

本项目使用仓库内的 `kernel/`（Go 模块 `xbai`）。应用主模块保持 `lansu`，产品名保持 LANSU。
Norma SDK 的 host、模型传输、工具与会话实现已退役，继承的 Schema 校验器和 noa 压缩源码也已替换。
这次迁移更换了实际执行实现，并非只改包名或导入别名。不需要另一个本机源码目录或远程 Norma 模块。

## 实际调用路径

```text
agent/ 业务 Agent → xbai/session.Session / Query
                   → xbai/harness.Runner
                   → xbai/llm 原生模型协议
                   → xbai/tool 原生工具注册表与执行
```

```text
kernel/
├── session/       应用会话、事件、收尾、恢复与子任务组装
├── harness/       模型/工具循环、整批预检、调度与执行
├── llm/           统一消息、模型协议、签名状态、Token/缓存用量
├── tool/          工具契约、Schema 校验、本地工具和托管进程
├── permission/    审批、硬拒绝、只读角色与副作用策略
├── contextview/   xbai 范围摘要、不可变原文归档与分页读取
├── compaction/    工作记忆、Token 预算和溢出恢复
├── transcript/    私有 JSONL、显式历史数据读取与迁移
├── dispatch/      Agent/模型/端点的共享准入池
├── subagent/      子任务依赖、角色、验收、状态和取消
├── skill/         本地技能索引、正文加载和工具解锁
├── mcp/           原生 MCP 传输
├── sandbox/       隔离 Worker 协议和执行后端
└── agentcore/     独立 SDK/CLI 的高层引擎
```

`kernel/host/` 和 `kernel/noa/` 已移出工作区，生产代码和测试均不再导入它们。
根 `go.mod` 使用 `require xbai v0.0.0` 与 `replace xbai => ./kernel`。
其他常规 Go/npm 依赖仍按各自许可证使用，来源声明不会被删除。

## 保留的应用能力

- Anthropic、OpenAI Chat、Responses、Gemini 的流式/非流式请求、工具消息和签名协议状态。
- Token 输入/输出、缓存读取/写入、部分失败用量；用量继续进入平台原有统计与探索数据。
- 整批工具参数预检、默认参数提前准备、审批硬拒绝、Hook 改写后的重新检查、延迟工具授权。
- MCP、Skill、完整调用 ID、附加指令、原文落盘和分页读取。
- 本地文件工具、后台命令、交互 Shell、任务查询/停止、待办与完成通知。
- 父子任务共享准入，子会话独立记录，只读角色继承，取消等待子任务退出，子任务用量汇总。
- 工具截止、预算续跑、输出截断恢复与独立收尾阶段。
- 会话恢复、旧块式消息/JSONL 的只读解码；迁移写入 `session-<id>.jsonl`，保留旧文件。
  中断的工具尾部补记失败结果，不自动重放副作用。
- 任务删除、冷归档和恢复同时识别旧日志、新日志分段及上下文原文目录。
- 原有总览 Token 图、缓存命中、活动、任务、资产、流量和探索链路均保留。

## 上下文设置与旧数据

界面入口为 **系统设置 → xbai 上下文归档**，默认关闭。
新设置键为 `xbai_context`，读取旧 `noa_compaction` 作为回退；新设置优先。
SDK 配置使用 `context_backend: adaptive`；`noa` 只作为已有配置的兼容别名。
这两个值现在都执行 `contextview` 的 xbai 范围归档代码。

新状态保存为 `xbai-context.json`，不覆盖旧 `state.json`。
新目录为 `context/<会话名>`；已有 `noa/<会话名>` 目录继续作为旧数据位置读取。
摘要只改变请求视图，原始目标、系统指令、技能、签名消息与完整工具交换受保护。
容量不足时缩减较旧完整消息并保留引用；受保护内容仍放不下时明确返回错误。
原文可通过 `read_context_message` / `read_context_archive` 分页读取。

## 隔离与构建

沙箱默认关闭。系统设置支持 Docker、WSL + Docker、Bubblewrap 和 WSL + Bubblewrap。
启用后本地文件/命令工具进入 Worker；初始化失败终止会话，不回退宿主处理器。
隔离模式不开放交互 Shell 或分离后台命令；平台数据库与 MCP 工具仍由平台执行。
容器不继承宿主密钥环境。镜像须由用户准备，运行时不会自动拉取。

```powershell
# 使用已经静态导出的前端；修改前端后先按 README 的步骤更新内嵌资源。
go build -tags embedui -trimpath -o dist/lansu.exe ./cmd/lansu
Push-Location kernel
$env:CGO_ENABLED='0'; $env:GOOS='linux'; $env:GOARCH='amd64'
go build -trimpath -o ../dist/xbai-worker-linux ./cmd/xbai-worker
Remove-Item Env:CGO_ENABLED,Env:GOOS,Env:GOARCH
Pop-Location
```

产物为 `dist/lansu.exe`、`dist/xbai-worker-linux`，发布目录为 `dist/lansu-windows-amd64/`。
仍使用现有数据库、配置和数据目录。本次没有启动或迁移生产数据库，也未新增抓包实现。
登录后的 `/api/agent-runtime` 返回 `agent_backend: xbai/harness.Runner` 和 `agent_source: embedded:kernel`。
运行 API 保持 JWT/Basic Auth；取消操作校验运行代次。

## 验证边界（2026-11-09）

- 内核全套测试、Linux 独立 PostgreSQL 16.11 的全部业务测试包通过。
- session/llm/tool/contextview/dispatch/harness 竞态检查通过。
- 新增协议、流中断记账、历史恢复、批次/默认参数/审批和任务归档回归测试。
- Windows + WSL + Docker 真容器验证文件、命令、密钥环境隔离和不回退宿主通过。
  其他沙箱后端保留依赖探测与失败关闭，未宣称逐后端实机验证。
- 使用现有 Claude 客户端配置完成网关流式/非流式本地工具调用闭环；该配置实际指向网关映射模型，
  因而不声称真实 Claude 模型验证。凭据未复制到项目。
- 用户暂无 Gemini 凭据；Gemini 完成流式/非流式、签名恢复、工具结果和故障的本地协议验证。
- 前端保留 LANSU 英文品牌和完整仪表盘，更新上下文设置说明，并通过 TypeScript/静态导出构建。

本轮日志在 `D:/Temp/baisha/native-*.log` 与
`D:/Temp/baisha/artex-integration-runtime/lansu-native-*.log`。
源代码迁移前备份：`D:/Temp/baisha/lansu-before-native-migration-20261109.zip`。
退役源码备份：`D:/Temp/baisha/lansu-retired-norma-20261109/`，不参与构建或发布。
