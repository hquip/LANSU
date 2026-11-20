> 历史阶段记录：下文的旧路径、noa 名称与评测数字属于早期版本。当前实现及验证以仓库根目录 NATIVE_MIGRATION.md、EMBEDDED_KERNEL.md 为准；旧压缩执行源码已退役。

# 本地能力整合与使用

工作目录为 F:\111\cursor\agent，Go 模块为 xbai。本轮没有新增抓包、代理拦截或 MITM 功能。

## 工具链统一

工具接口、注册表、Schema 校验和 Invoke 都归入 tool；延迟发现归入 harness/deferred_tools.go。已移除第二套工具内核和桥接层。所有工具继续经过整批预检、Scope、审批、硬检查和 panic 隔离。桌面边界 embedded 保持兼容。

上游来源及许可证保留在 THIRD_PARTY_NOTICES.md 和 licenses。源码已本地化，署名不表示运行时依赖上游模块。

## 模型协议数据

llm.ProtocolState 保存 Claude 原始 thinking/redacted_thinking/content blocks、Responses 原始 output（含 encrypted_content）、Gemini parts/thoughtSignature，以及兼容接口 reasoning_content。流式和非流式均接入，普通显示回调只接收可见文本。

协议状态与 provider、配置模型、端点和消息指纹绑定。切模型、换端点、编辑、脱敏或压缩消息后不复用失效签名；原块不做原位改写。私有会话可持久化、深拷贝和恢复，token 估算计入这些数据。被拒绝并改写为占位符的工具批次不复用原签名。

noa 对保留的签名消息不插入正文标签，引用另列。紧急缩减只处理旧消息；完整工具交换与近期消息受保护。长历史引用本身过大时，可用紧凑索引替代旧视图，原文仍可按 ref 检索。压缩后的投影视图不等于完整审计历史。

## 按角色选择模型

角色由宿主配置，模型只能选择角色名，不能指定任意端点或密钥。示例：

```yaml
runtime:
  subagent_roles:
    researcher:
      readonly: true
      max_steps: 10
      max_model_calls: 12
      model_route:
        provider: openai_compatible
        model: YOUR_MODEL_ID
        base_url: https://YOUR_GATEWAY/v1
        wire_api: chat_completions
        api_key_env: XBAI_RESEARCH_API_KEY
        max_tokens: 2048
        context_window_tokens: 32768
```

路由密钥只从指定环境变量读取，缺失时报错，不借用父模型密钥。输出和上下文容量按角色配置或目录推断，未知模型保守采用 32768，可显式覆盖。路由不会放宽父角色工具、只读、Scope 和调用额度；审计 Trace 记录所选模型。

## MCP

Streamable HTTP 可监听 GET SSE 服务器事件；连接恢复携带 Last-Event-ID。GET 恢复不会重发产生副作用的 POST，POST 中断仍由宿主决定如何处理。404 会话过期需要重连。连续重连最多 8 次；不支持 GET 的服务器可返回 405。

notifications/tools/list_changed 使旧工具包装器立即失效；下一次注册表装配重新拉取 Schema。没有显式 ToolAllow 时，新名字不会自动获得旧连接的权限。静态宿主 roots/list 与 ping 可响应；sampling/elicitation 默认拒绝，不给予服务器任意模型或用户交互权限。

OAuth 当前支持 Streamable HTTP 与预注册 public client：资源元数据/授权服务器元数据发现、PKCE S256、state、resource/audience 绑定、过期前刷新及轮换 refresh token。动态客户端注册、设备码和自动浏览器回调监听尚不支持。

```yaml
mcp:
  enabled: true
  servers:
    - name: research
      enabled: true
      transport: streamable_http
      url: https://YOUR_MCP/mcp
      tool_allow: [search]
      effects: [read, network]
      oauth:
        client_id: YOUR_REGISTERED_PUBLIC_CLIENT_ID
        redirect_url: http://127.0.0.1:8765/callback
        issuer: https://YOUR_AUTH_SERVER
        scopes: []
        token_file: C:/Users/YOUR_USER/.agent/oauth/research.json
```

token_file 必须是绝对路径，宜放在源码工作区之外。Windows 为文件设置当前用户与 LocalSystem 专用 ACL；其他系统使用 0600。刷新失败不会自动重放工具调用。不能同时配置 bearer_token_env。

```powershell
go run ./cmd/xbai-mcp-auth start --config C:/path/config.yaml --server research
# 在浏览器完成登录后，执行 finish 并在标准输入粘贴完整回调 URL。
go run ./cmd/xbai-mcp-auth finish --config C:/path/config.yaml --server research
go run ./cmd/xbai-mcp-auth status --config C:/path/config.yaml --server research
go run ./cmd/xbai-mcp-auth logout --config C:/path/config.yaml --server research
```

## 私有日志维护

transcript.Store 使用进程锁保护活动会话，并在追加、修复及清理时互斥。默认每段 64 MiB；单条 8 MiB、每次重放总量 512 MiB，超过上限显式失败。旧段按序读取，完整原文不被滚动丢弃。

尾部未提交行默认报错。repair 只允许修复最后一个未换行的尾部，完整损坏记录仍报错；修复前保留 .bak。完整 JSON 缺换行时补换行，不丢该记录。

```powershell
go run ./cmd/xbai-storage repair --root .agent/data/transcripts --session CHILD_ID --parent PARENT_ID
# 查看预览后，--apply 才写入。独立主会话的 parent 留空。
go run ./cmd/xbai-storage repair --root .agent/data/transcripts --session CHILD_ID --parent PARENT_ID --apply
go run ./cmd/xbai-storage prune --root .agent/data/transcripts --ttl-days 30 --max-mb 1024 --keep IMPORTANT_ID
```

prune 默认预览；--apply 才删除候选日志。只处理已结束的独立日志，保留活动、未完成、显式 keep、父子关联和恢复引用。为避免破坏恢复链，不删除主会话 JSON、工具输出归档、noa 归档、证据和修复备份；因此配额可能无法降至目标值。本轮不是全数据目录自动垃圾回收器。

## 隔离执行

可选 bwrap（Linux）、wsl-bwrap（Windows + WSL Ubuntu）和 docker。默认 disabled。wsl-bwrap 需要 /usr/bin/bwrap 与 /usr/bin/env。Docker 需要本机 Docker CLI/daemon 及预先拉取的 Linux 镜像，不自动拉取。

先构建位于可写源码工作区之外的 Linux worker：

```powershell
$workerDir = Join-Path $env:USERPROFILE '.agent/bin'
New-Item -ItemType Directory -Force -Path $workerDir | Out-Null
$env:GOOS = 'linux'
$env:GOARCH = 'amd64'
$env:CGO_ENABLED = '0'
go build -o (Join-Path $workerDir 'xbai-worker') ./cmd/xbai-worker
Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED
```

```yaml
runtime:
  sandbox:
    backend: wsl-bwrap
    worker: C:/Users/YOUR_USER/.agent/bin/xbai-worker
    network: none
    timeout_seconds: 60
    memory_mb: 512
```

只将工作区读写挂载给 worker；worker 只读挂载并校验摘要。Bubblewrap 使用独立用户、挂载、进程、网络等命名空间，系统程序目录只读；宿主 home、盘符、密钥环境变量不可见。网络默认 none。Docker 可显式启用 bridge，另有只读根、去 capabilities、no-new-privileges、PID 上限与可选硬内存限制。Docker 使用非 root UID 65534，工作区必须允许该 UID 写入。

Bubblewrap 的 memory_mb 对托管命令使用 Linux RSS/PSS 采样终止，不等同于 cgroup 硬内存限制。Windows 侧关闭输入管道会取消 Linux worker 的命令进程树。容器超时只清理带本次随机名称与所有权标签的容器。

文件读写、补丁、前台命令、部分 Git 与静态审计走 worker；后台 shell、LSP、任意本地扩展、MCP 和宿主网络工具在此模式下不暴露，不回退到宿主执行。Skill、Memory、上下文、审批、会话和报告等可信控制能力仍在宿主运行；模型 API 也在宿主。自审采用不启动子进程的静态证据采集，后续修复继承同一隔离配置。宿主自行提供的回调属于受信任控制代码。

## 静态审计和 SARIF

workspace_security_scan 已加入原生工作区工具。独立入口无需模型密钥：

```powershell
go run ./cmd/xbai-audit --root C:/path/project --output tmp/audit.json --sarif-out tmp/audit.sarif
go run ./cmd/xbai-audit --root C:/path/project --import-sarif C:/path/report.sarif --output tmp/imported.json
```

Go 使用 go/parser，Python/JavaScript/TypeScript 使用词法前端；支持请求输入、赋值传播、唯一函数名的有界跨文件摘要、SQL/命令/路径/SSRF sink。参数化 SQL 的绑定值和普通 argv 参数不会仅因外部输入而作为 SQL/命令注入。静态工具不运行目标代码。

这是路径不敏感的启发式检查：不解析完整类型和依赖、动态派发或跨语言数据流，不假定任意清洗器有效。文件最多 1000、源码总量 16 MiB、单文件 1 MiB、摘要最多 12 轮、结果最多 500；超限或 Go 语法失败会报错。所有结果均为 suspected，须复核，不能直接作为 confirmed 证据。

SARIF 2.1.0 导入支持本地 artifact 索引和 URI base、源码位置、codeFlows/threadFlows。只接受工作区内路径，不读取远端 URI，不启动外部分析器。展示首个线程，完整原始 result 另保留；再次导出会生成标准位置和流程，并在 properties.original_result 保留原记录。这不是任意 SARIF 扩展的无损转换。

## 验证记录

固定评测分 core（3 项）、security（2 项）和 history（1 项）。评分检查真实产物；安全任务先验证漏洞基线，再检查修复后的参数绑定和静态复测结果。history 从私有种子会话恢复并触发上下文缩减。offline_scripted 只校验运行管线；live_model 才调用真实配置模型。

```powershell
go run ./cmd/xbai-eval --check
go run ./cmd/xbai-eval --suite all --output tmp/eval-offline.json
go run ./cmd/xbai-eval --live --suite all --output tmp/eval-live.json
# --keep-artifacts 可保留生成的项目和私有 Trace；不打印 API 密钥。
```

本机本轮使用已有 DeepSeek 配置：

| 评测 | 结果 | 调用 | tokens | 报告 |
| --- | --- | ---: | ---: | --- |
| summary，完整 6 项 | 6/6，无人工介入 | 23 | 56996 | tmp/eval-live-all-summary.json |
| noa，首次完整 6 项 | 5/6，长历史容量不足 | 27 | 77629 | tmp/eval-live-all-noa.json |
| noa，修复后长历史定向复测 | 1/1，无人工介入 | 4 | 27441 | tmp/eval-live-noa-history-final.json |

noa 保持实验性和默认关闭；这些小样本仅用于运行回归，不适用于模型能力排名。最新评测将单次输出限额统一限制为 2048 tokens，长历史本地上下文容量设为 12000 tokens。

本机 WSL Bubblewrap 已实际验证工作区读写、宿主目录/环境变量隔离、网络隔离、取消与无宿主扩展回退。Docker 后端、真实 Claude/Gemini/OpenAI 服务和外部 MCP OAuth 服务没有做线上端到端测试；对应协议使用本地 HTTP/SSE 服务验证。

协议参考：[OpenAI reasoning](https://developers.openai.com/api/docs/guides/reasoning)、[Claude thinking/tool workflows](https://platform.claude.com/docs/en/build-with-claude/thinking-tool-workflows)、[MCP 2025-06-18 authorization](https://modelcontextprotocol.io/specification/2025-06-18/basic/authorization)、[MCP transports](https://modelcontextprotocol.io/specification/2025-06-18/basic/transports)、[SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)。
