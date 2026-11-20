> 本目录作为 LANSU 的内置源码内核使用。主程序入口为仓库根目录的 `cmd/lansu`，
> 不是本目录的 CLI。应用会话接口在 `session/`，执行循环在 `harness/`；
> 详见 [接入说明](../EMBEDDED_KERNEL.md)。以下为内核自身的 CLI/SDK 文档。

# x-bai CLI

当前源码使用本地模块 **`xbai`**，项目内使用 `import "xbai/hook"` 等本地导入。
保留多模型/图片协议、整批工具预检、Scope、主动授权、审批、覆盖 Gate 和持久化；
工具协议、参数校验和按需发现已统一到本地 `tool/`，不再保留双套工具内核，也不依赖上游 Go 模块。

新增任务依赖图、全树资源池、独立验收、失败策略和子 Agent 状态/取消见 [调度说明](docs/scheduling.md)。

新增 AST 审计、持久队列、独立子工作区、模型路由、统一命令和验证矩阵见 [持久运行能力](docs/durable-runtime.md)。

上一轮的模型协议保留、角色模型路由、MCP OAuth/事件、存储维护、隔离执行、静态审计及评测见 [能力整合说明](docs/consolidation.md)。
来源与许可见 [第三方源码说明](THIRD_PARTY_NOTICES.md)。源码采用根目录能力包布局：`agentcore`、`harness`、`compaction`、`hook`、
`llm`、`tool`、`permission`、`subagent` 等可直接导入。详见 [架构与迁移说明](docs/architecture.md)。
构建需要 **Go 1.26.3 或更新版本**（Go 工具可按 `go.mod` 自动选择工具链）。

可在配置中启用延迟工具 Schema，并设置步数预算耗尽后的收尾：

```yaml
runtime:
  deferred_tools: [workspace_call_graph, workspace_go_import_graph]
  settlement_turns: 1 # 0 关闭，最多 2；收尾不执行工具，任务仍返回未完成
```

模型通过 `SearchExtraTools` 查找被延迟的工具，通过 `ExecuteExtraTool` 调用。
工具可见性、Scope 与审批在实际调用时重新检查。默认 `deferred_tools: []` 保留完整 Schema。

运行时还支持并发安全工具调度、技能压缩保护、大输出分页读取、并行子任务与独立审计、
共享预算、完整生命周期 Hook、Token 感知压缩及结构化用户问答。
配置、SDK 接入与边界见 [运行时能力说明](docs/runtime-features.md)。
新增规划审批、角色、技能解锁、续写、进程内存限额、后台通知、网页研究与可选 xbai 范围归档，
见 [增强能力与固定任务评测](docs/advanced-capabilities.md)。

**x-bai** 是从旧项目内核重建的纯 Go 网络安全命令行 Agent，主要面向明确授权的
渗透测试，并兼顾白盒代码审计、漏洞修复和复测。项目不包含 Gin、Dashboard 或浏览器
前端，也不使用僵化的固定阶段流水线；模型根据 scope 动态建立攻击面、参数覆盖、验证步骤
和证据链。底座包括模型工具循环、HTTP 探测、工作区/Patch、代码索引、LSP、会话恢复、
Skills、Memory、证据图和可选 MCP。

## 快速开始

```powershell
go build -o x-bai.exe ./cmd/x-bai
go run ./examples/custom-tool # 离线体验公开 SDK，无需模型密钥
x-bai.exe --version
x-bai.exe config init
x-bai.exe tools
x-bai.exe doctor
# 不带子命令时直接进入交互界面
x-bai.exe
```

编辑 `%USERPROFILE%/.agent/config.yaml`（Linux/macOS 为 `~/.agent/config.yaml`），至少设置：
为了不丢失旧会话、Memory 和本地工具，x-bai 暂时保留 `.agent` 作为兼容状态目录；
产品名、命令、Go 包和模型工具命名空间已分别统一为 `x-bai`、`xbai` 和 `xbai_*`。

```yaml
llm:
  enabled: true
  stream: true
  provider: openai_compatible # Pi 40 providers + ollama；运行 x-bai providers 查看
  base_url: https://api.openai.com/v1 # Claude 原生可留空，默认官方地址
  api_key: "你的 API key"
  model: "你的模型"
  max_context_chars: 120000
runtime:
  approval: ask       # ask | auto | readonly
  tool_profile: pentest # minimal | review | code | pentest | full
  self_review: true
  review_iterations: 1
  review_steps: 6
  review_verify: true
  review_commands: []
  review_required: false
```

`anthropic`/`claude` 使用原生 Messages API；其它供应商和中转站使用
OpenAI-compatible Chat Completions 或 Responses API。`ollama` 留空 `base_url`
时默认连接 `http://127.0.0.1:11434/v1`。

### 多模型厂商

x-bai 内置 Pi 的 **40 个 provider**，另外提供 Ollama 本地适配器。常用 provider
包括 `openai`、`anthropic`、`google`（Gemini）、`deepseek`、`groq`、`mistral`、
`openrouter`、`xai`、`zai`、`qwen-token-plan`、`moonshotai`、`minimax`、`xiaomi`
以及 `ollama`。查看完整目录、默认 endpoint、协议和环境变量：

```powershell
x-bai.exe providers
x-bai.exe providers --supported-only
x-bai.exe providers --json
```

模型可以用 `provider/model` 形式选择，模型 ID 中后续的 `/` 会原样保留：

```powershell
x-bai.exe --provider deepseek --model deepseek-chat run "审查 API"
x-bai.exe --model openrouter/anthropic/claude-3.7-sonnet run "审查 API"
x-bai.exe --provider google --model gemini-2.5-pro run "分析代码"
```

常用 API key 只从对应环境变量读取，例如 `OPENAI_API_KEY`、`ANTHROPIC_API_KEY`、
`GEMINI_API_KEY`、`DEEPSEEK_API_KEY`、`GROQ_API_KEY`、`MISTRAL_API_KEY`、
`OPENROUTER_API_KEY`、`XAI_API_KEY`、`ZAI_API_KEY`。目录中标记为
`credentials_required` 的 provider 需要 OAuth、云凭证或自定义 endpoint，x-bai
会明确报错，不会把请求错误地发到 OpenAI endpoint。
Anthropic 还支持 `ANTHROPIC_AUTH_TOKEN`（Bearer/OAuth）；它优先于 `ANTHROPIC_API_KEY`，
token 只在请求头中使用，不会写入会话或诊断记录。
主模型默认使用流式文本输出；可用 `--no-stream` 临时关闭，JSON 模式会输出
`model_delta` JSONL 事件并在最后保留完整 `result`。

自审默认继承 `llm` 配置；可在 `review:` 中指定第二个模型和网关。使用独立模型
能减少主 Agent 与审查 Agent 的同源偏差。
`review_verify` 会在审查前运行最多两个自动识别的测试/检查命令；也可以用
`--review-command "go test ./..."` 显式指定，命令必须通过内置白名单。
自动跟随 `pentest` 或 `code-audit` 的 self-review 始终为纯静态模式，即使配置开启
`review_verify` 也不会执行不可信目标仓库中的测试或 Git 命令；普通 coding/review 任务仍可使用验证。
当 `review:` 中填写独立的 `model`、`provider` 或 `base_url` 时，即使主 `llm.enabled`
为 `false` 也会启用审查模型。CI 可设置 `review_required: true` 或使用
`--strict-self-review`，让任何未通过的审查报告以非零状态结束；自动修复只会针对
带有明确 `evidence` 的中高危 finding，证据不足的问题会保留给人工复核。
未配置 reviewer 时，`self-review` 会退化为确定性检查并保存明确标记为“不完整”的报告，
不会把缺少语义审查误报为通过。
审查工具会自动跳过 `.agent`、`.git`、`.env`、凭据和私钥类文件，并对审查证据中的
常见 token/password 字面量做脱敏。
每轮审查会在 `.agent/data/reviews/` 同时保存结构化 JSON 报告与受限 Markdown 复盘；
复盘包含目标、验证、findings 和下一步，不复制完整 diff。

执行授权渗透任务时必须显式给出 scope；会改变远端状态的请求还需 `--active`：

```powershell
x-bai.exe pentest --allow-domain lab.example.test "枚举攻击面并验证认证与越权风险"
x-bai.exe pentest --active --authorization-ref ENG-2026-018 --allow-url https://lab.example.test/api/v1 --exclude-target https://lab.example.test/api/v1/payment "测试该 API 的完整参数面并记录请求响应证据"
x-bai.exe code-audit "追踪所有外部输入到 SQL、命令、文件和 SSRF sink 的数据流"
```

`--exclude-target` 优先于所有 allow 规则。`pentest` 会把 scope、资产、功能、端点、身份角色、
业务状态、12 类参数位置/结构、payload family，以及每个
`endpoint × role × state × parameter × payload` TestCase 保存到
`.agent/data/pentest_plans/<session>.json`。结束时 CLI 强制执行覆盖门禁：存在未测项、阻塞项，
或 confirmed finding 没有绑定原 endpoint/parameter 的后续复测时返回非零；宿主会把模型原文
标为“未通过 Gate 的草稿”，不会让其“全部完成”声明成为最终结论。`resume ID` 与
`run --session ID` 走相同 scope/Gate 恢复；渗透 session 缺失 coverage plan 时直接失败。

`pentest` 档的主动 `http_request` 必须提供 evidence context：角色、业务状态、参数 case、
payload family 和具体 variant。工具会离线解析实际请求的 parameter location/path/type，并把
这些 context 标记为模型 asserted 元数据，不直接视为证明。操作员检查实际请求/响应后使用：

```powershell
x-bai.exe attest <session-id> <test-case-id> --request-evidence request:<event-id> --response-evidence response:<event-id> --payload-variant <variant>
x-bai.exe waive <session-id> <asset|feature|endpoint|identity_role|business_state|parameter_case|payload_family|test_case> <record-id> --reason <reason>
```

CLI 会验证同 session 的真实 request→response edge、method/path 和参数 location/shape，再把该
证据对由操作员绑定到 role/state/payload 组合。若 TestCase 包含特殊维度，还需显式传入
`--response-driven`、`--parameter-name-tested` 或 `--version-tested`。所有 `not_applicable`
项必须由操作员通过 `x-bai waive` 显式确认；模型填写的 `block_reason` 不能单独跳过覆盖。
JSON 等结构化参数按完整规范 path 匹配，不能用嵌套叶子冒充顶层字段，也不能把不同 location
的 descriptor 拼成一个 TestCase。请求 inventory 一旦达到上限或出现未完整解析的错误就不能
用于 attestation；inventory 中每个实际 descriptor 都必须已纳入同 endpoint 的 ParameterCase，
不能只声明当前 cell 而遗漏同一请求中的额外参数。Gate 拒绝未 attested 或跨 TestCase 复用的
证据，并要求复测证据晚于原始 finding。

漏洞使用稳定 fingerprint 去重，状态分为 `confirmed`、`suspected`、`manual_review` 和
`false_positive`；最终 JSON/Markdown 位于 `.agent/data/security/reports/`。原始 HTTP 报文
只在当前工具调用中使用，事件、debug 和报告持久化会脱敏 Authorization、Cookie 和常见密钥。

执行代码审计、修复或复测任务：

```powershell
x-bai.exe run --profile code "检查当前项目的构建失败并修复"
x-bai.exe run --profile code --approval auto "运行测试并修复失败项"
x-bai.exe run --no-self-review "只执行主任务，不追加审查轮"
x-bai.exe run --provider claude --api-key "$env:ANTHROPIC_API_KEY" "审查当前改动"
x-bai.exe self-review "审查当前改动是否遗漏边界条件"
x-bai.exe self-review --fix "审查并修复当前 Agent 项目"
x-bai.exe resume <session-id> "继续上次未完成的工作"
# 只有明确需要外部/主动工具时才开启
x-bai.exe run --profile pentest --active --allow-domain example.com "使用已配置的 MCP 安全工具"
```

交互模式（两种写法等价）：

```powershell
x-bai.exe chat
x-bai.exe
```

启动后会显示 x-bai 品牌头、当前模型、工作区、工具档位和会话 ID，提示符为
`x-bai ›`。交互中输入 `/status` 重新查看状态，`/session` 查看会话 ID，`/exit` 退出。脚本或 CI 使用
`--json` 获取 JSONL 事件：

```powershell
x-bai.exe run --json --approval auto "运行检查并给出结果"
```

## 工具档位

`pentest` 是默认档位：包含受 scope 约束的 HTTP 工具、报文参数分析、受保护的只读代码
索引和漏洞证据图；它不执行目标仓库代码，也不能读取 `.agent`、`.env`、私钥或凭据文件。
它也不调用目标仓库的 Git 配置/驱动或暴露通用 context/debug/rollout 持久化内容。
`minimal` 保留基础工作区修改工具；`review` 是只读审查；`code` 用于明确需要修改代码的
任务；`full` 才暴露后台 Shell、文件监听和 Git 写入/远程操作。
工具权限仍由 `approval` 决定，主动请求必须额外启用 `--active`，MCP 工具未声明
`effects` 时按 unknown 处理并默认拒绝。

## 自定义工具

Agent 可以生成和调用你自己的本地工具，不需要 PowerShell，也不要求 Python。最短流程：

```powershell
x-bai.exe tool init packet_helper --description "解析自定义协议" --effects read
x-bai.exe tool build packet_helper
x-bai.exe tool list
x-bai.exe --approval auto tool test packet_helper --args '{"value":"sample"}'
x-bai.exe run --local-tools "使用已审核的 packet_helper 分析样本"
```

模板是独立 Go 命令，源码位于 `tools/<name>/`，manifest 位于
`.agent/tools/<name>.json`。运行时通过 stdin 接收：

```json
{"version":1,"tool":"packet_helper","arguments":{},"scope":{"allowed_domains":[]}}
```

stdout 必须只输出一个 JSON 对象，字段为 `content`、`data` 或 `error`。任务默认不加载
项目 manifest，只有显式传 `--local-tools` 才注册。本地工具使用
`exec.CommandContext` 直接启动，不经过 shell；命令必须是工作区内的相对路径，manifest
和可执行文件拒绝 symlink。所有自定义工具强制带 `exec` effect，首次调用仍经过审批，
manifest 声明的 network/write/destructive effects 只会提高权限要求，不能降低它。
声明 `network` 的本地工具会被宿主强制标为 active+unknown：必须同时传 `--active`，且
`auto` 不会静默批准；需要在 `ask` 模式核对具体参数。加载时固定可执行文件 identity 和
SHA-256，任务中途替换后会拒绝执行并要求重新审查/启动任务。
在 `pentest`/`code-audit` 中，任何本地 executable tool 都会额外保留 unknown effect，
因此 `auto` 模式拒绝调用，必须由操作员在 `ask` 模式逐次信任。

需要跨项目或远程工具时继续使用 MCP；简单的单进程工具优先使用上述本地协议。

`code/full` 档模型侧的 `workspace_run_command` 也不再固定依赖 PowerShell。优先传
`{"argv":["program","arg1","arg2"]}` 直接执行；只有确实需要管道、重定向或 shell
语法时才传 `command`，并可显式指定 `shell: powershell|cmd|sh`。Windows PowerShell
使用 UTF-16LE EncodedCommand 和 UTF-8 I/O；前台/后台超时会终止整个进程树，输出在
写入时限流并返回结构化 `exit_code/timed_out/stdout/stderr`。
严格 `pentest` 档不暴露命令执行、项目测试、写文件或任意 LSP server，只保留受保护的
静态代码分析和 scope 约束的网络工具，避免目标代码或 curl/PowerShell 绕过授权边界。

## 配置层级

```text
默认值
  < %USERPROFILE%/.agent/config.yaml
  < --config 显式信任并指定的文件
  < AGENT_* 环境变量
```

目标项目中的 `.agent/config.yaml` 默认不自动加载，防止不可信仓库重定向模型网关并窃取
环境 API key，或把 approval/tool profile 改为高权限。确需使用项目配置时显式传
`--config .agent/config.yaml`；本地 tools manifest 仍需单独 `--local-tools` 才启用。

项目和用户级 `AGENTS.md` 会按层级加载到系统提示词。Skills 使用配置的 `skills.dirs`
递归索引，正文只在模型调用 `load_skill` 时读取。Memory 按工作区路径隔离，存储在
`.agent/memory`。
默认还会加载项目 `skills/`、项目 `.agent/skills/`、可执行文件旁的 `skills/` 和用户
`~/.agent/skills/`。仓库随附授权渗透方法论、HTTP 全参数覆盖、安全代码审计和证据复测 skills。

## MCP

MCP 默认不启动。需要时在配置中显式启用：

```yaml
mcp:
  enabled: true
  servers:
    - name: filesystem
      enabled: true
      transport: stdio
      command: npx
      args: ["-y", "@modelcontextprotocol/server-filesystem", "C:/work/readonly"]
      effects: [read]
    - name: remote-tools
      enabled: false
      transport: streamable_http
      url: https://mcp.example.com/mcp
      bearer_token_env: MCP_REMOTE_TOKEN
      effects: [read, network]
```

MCP 工具只有在 `mcp.enabled=true` 或命令带 `--mcp` 时才启动，会使用 `服务器名_工具名` 的名称注册；没有 `effects` 的服务器工具视为
未知副作用，需在 `ask` 模式下逐次批准。支持 stdio、legacy SSE 和 Streamable HTTP；启动 stdio/HTTP 服务器本身也会经过一次审批，
避免仅因项目配置就执行外部进程或发起网络连接；`x-bai tools` 只会在获批后连接服务器。
单次任务可用 `--no-mcp` 强制关闭配置中的 MCP。普通非安全任务显式加 `--mcp` 后，`auto`
模式可按已声明 effects 启动服务器；`pentest`/`code-audit` 不取消 unknown 启动风险，并给
每个外部工具调用额外附加 unknown，因此 `auto` 拒绝，必须在 `ask` 模式逐次信任。外部
stdio MCP 与本地 executable tool 以当前用户权限运行，获批即视为 operator-trusted 扩展。
MCP scope 检查递归覆盖嵌套值、内嵌 URL、原始 HTTP request line/Host 和 JSON key 中的 URL，
不能把越界目标藏在 `raw_request`/`packet` 字符串中。
stdio JSON-RPC 帧和所有 MCP 工具结果都有大小上限；返回文本在进入模型、终端和 debug 前
脱敏常见 header、命令行 secret flag 与独立 token 格式。
HTTP Bearer 凭证只通过 `bearer_token_env` 指定环境变量名，token 值不会写入配置、URL query、运行时状态或审批记录；变量不存在、为空或含空白/控制字符时连接会失败。Bearer 端点必须使用 HTTPS，只有 localhost/loopback 实验服务可使用 HTTP；配置的 MCP endpoint 不接受 query 或 fragment。
Streamable HTTP 收到 session 404 时会立即使本地会话失效且不会重放原工具调用；当前需执行 `mcp test` 或开始新任务来重建会话。独立服务端 SSE GET、Last-Event-ID 恢复、服务端发起的 request/notification（包括 `tools/list_changed` 动态刷新）和 OAuth 授权流程尚未实现。
运行时管理配置保存在 `.agent/data/mcp_servers.json`（权限为用户私有），可用：

```powershell
x-bai.exe mcp list
x-bai.exe mcp add --enabled local npx -- -y my-mcp
x-bai.exe mcp add --transport streamable_http --url https://mcp.example.com/mcp --bearer-token-env MCP_REMOTE_TOKEN remote-tools
x-bai.exe mcp enable local
x-bai.exe mcp disable local
x-bai.exe mcp test local
```

`mcp add` 默认保存为禁用状态；`mcp test` 和实际运行仍会遵守 `--approval`。

## 验证

```powershell
go test ./...
go vet ./...
go test -race ./...
go build -trimpath -ldflags "-s -w" -o x-bai.exe ./cmd/x-bai
```
