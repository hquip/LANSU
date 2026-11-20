# 持久任务、独立子工作区与模型路由

本轮继续在 F:\111\cursor\agent 实现，模块仍为 xbai。抓包不在本轮范围。

## 统一入口

主程序现在提供 audit、storage、tasks、workspaces、mcp auth 和 doctor --probe。原有独立 cmd 入口保留。

```powershell
.\x-bai.exe audit --path C:/project --output audit.json --sarif-out audit.sarif
.\x-bai.exe storage repair --session SESSION_ID --parent PARENT_ID
.\x-bai.exe storage prune --ttl-days 30 --max-mb 1024
.\x-bai.exe mcp auth start SERVER
.\x-bai.exe mcp auth finish SERVER
.\x-bai.exe doctor --probe --json
```

storage 默认预览，--apply 才修改或清理日志。doctor --probe 测试可信解析器与已配置的隔离后端，不发送模型请求。

## AST 审计

Go 使用 go/parser；JS/JSX/TS/TSX 由 esbuild 在内存解析、降级后交给 goja AST 遍历，并通过生成的 source map 映射回原文件行号。不会加载目标 tsconfig、项目插件、依赖模块或外部 source map，也不执行 JavaScript。

Python 使用已安装的 Python 3.8+ 标准库 ast。解释器以 -I -S 启动，工作目录为临时目录，输入只经 stdin JSON 传递，不导入或执行目标代码。Windows 支持现有可信 Python shim；也可用 XBAI_AUDIT_PYTHON 指定绝对解释器路径。Python 3.8 使用受限 AST 表达式投影，较新版本使用 ast.unparse。

已增加多行语句、导入别名和明确本地模块的跨文件摘要，支持函数表达式/箭头函数与 TypeScript 类型擦除后的原始位置。int/float/Number/parseInt/parseFloat 的 SQL 数值清洗只在未被本地绑定覆盖时使用，不泛化为其他 sink 的安全证明。

表达式数据流仍是有界、路径不敏感的启发式分析；动态派发、复杂包解析、闭包和任意清洗器未作完整证明。结果统一为 suspected。报告 frontends 明确记录使用的解析器；--lexical 才显式启用旧词法前端，不会因缺少 Python 而静默降级成“检查通过”。

## 持久队列与恢复

队列位于运行数据目录 queue/ 下，任务保存工作区、配置路径、权限模式、授权 Scope、会话 ID、状态与尝试次数；密钥不复制进任务定义。任务目标会脱敏，敏感值应通过宿主环境或配置引用提供。

```powershell
.\x-bai.exe --cwd C:/project --profile code --approval auto tasks add '完成这个本地文件任务'
.\x-bai.exe --cwd C:/project tasks list
.\x-bai.exe --cwd C:/project tasks run TASK_ID
.\x-bai.exe --cwd C:/project tasks work --limit 3
.\x-bai.exe --cwd C:/project tasks pause TASK_ID
.\x-bai.exe --cwd C:/project tasks recover TASK_ID
.\x-bai.exe --cwd C:/project tasks resume TASK_ID
.\x-bai.exe --cwd C:/project tasks show TASK_ID
```

run/work 由用户启动，顺序消费 queued 任务；没有安装系统后台服务。活动任务持有跨进程运行锁，其他进程不能恢复或核对该任务。pause 请求会取消当前运行；若中断发生在副作用期间，会进入 needs_review。进程崩溃后的 running 不会自动抢占，须 recover。

operation 日志在执行写入、执行、网络和委托动作前提交 started；成功后提交脱敏结果。相同会话/调用 ID、参数和 Scope 可重放已提交结果；冲突 ID 会拒绝。结果不明确、执行报错或结果落盘失败会保留 uncertain，阻止新的副作用继续执行。

检查点在副作用前保存；队列模式下保存失败会停止执行。恢复时补回已提交的工具结果；纯读取可重新请求；缺少可信结果的副作用需要人工核对。不会据错误文本猜测远端到底有没有执行。

```powershell
.\x-bai.exe tasks reconcile TASK_ID --session SESSION_ID --call CALL_ID --status completed --result '已实际核对的结果'
# 只有确认没有执行时才使用 not-executed，随后 resume。
.\x-bai.exe tasks reconcile TASK_ID --session SESSION_ID --call CALL_ID --status not-executed
```

这保证的是已记录调用的恢复边界，不是任意外部系统的事务或按业务意图去重。跨服务 exactly-once 还需要服务自身的幂等键/事务支持。一个新的调用 ID 代表新的模型请求，不自动认定它与过去操作等价。

## 独立子工作区

```yaml
runtime:
  subagent_workspace: isolated # shared 保持原有宿主兼容行为
```

子 Agent 在私有源码快照中工作，权限和工具集合继续取父任务交集。嵌套子任务基于其父快照创建自己的快照。未声明工作区重绑定的宿主扩展不传给隔离子任务。

未启用 OS sandbox 时，子任务仅保留可重绑定的文件工具及可信控制能力，去掉任意宿主命令；启用 sandbox 时，命令在对应子工作区的隔离 worker 中运行。Git 元数据、运行状态、敏感目录和大型依赖目录不复制。源码快照不同于 Git worktree，不自动管理 Git 分支。

完成后在同一审批、hook、planning 和文件写入门控下检查差异再合并。审批后差异发生变化会拒绝。活动子工作区持有进程锁，不能被 CLI 提前合并或回滚。相同文件上不重叠的行编辑可合并，重叠编辑保留为冲突；冲突预检不改父文件。

合并前保存计划和备份。应用途中出错或进程崩溃时保留 merging 状态和已应用部分，使用 rollback 核对后回滚，不会盲目覆盖检测到的后续编辑。对不受同一锁控制的外部编辑器，不承诺整个文件系统的原子事务。

```powershell
.\x-bai.exe workspaces list
.\x-bai.exe workspaces diff BRANCH_ID
.\x-bai.exe workspaces merge BRANCH_ID
.\x-bai.exe workspaces rollback BRANCH_ID
```

快照最多 10000 个文件、总量 128 MiB、单文件 16 MiB；合并内容日志最多 8 MiB。符号链接和特殊文件拒绝；复制保留已有文件可执行位，但不实现完整文件系统属性或纯权限变更合并。已合并分支不复用为新的写任务；未完成 ready 分支可继续恢复。

## 模型故障切换与费用预算

主模型和角色 model_route 均可配置 routing。备用路由从自己的 api_key_env 读取密钥，不继承主路由凭据；全部配置在首次请求前校验。限流、连接故障和服务端暂时故障可退避/切换；鉴权、格式和输出损坏错误不盲目重试。已经开始响应或返回流式片段时不切换。

以下费率数字仅演示字段，必须换成你实际接口的费率：

```yaml
llm:
  context_window_tokens: 32768
  routing:
    max_attempts: 3
    base_delay_ms: 250
    max_cost_usd: 0.25
    primary_pricing:
      input_per_million: 1
      output_per_million: 2
    fallbacks:
      - provider: openai_compatible
        model: YOUR_BACKUP_MODEL
        base_url: https://YOUR_BACKUP_GATEWAY/v1
        api_key_env: BACKUP_API_KEY
        context_window_tokens: 32768
        max_tokens: 2048
        pricing:
          input_per_million: 1
          output_per_million: 2
```

额度在请求前预留，按配置上下文容量和输出上限保守估算；有实际 usage 时结算，无 usage 的失败保留预留费用。子角色与重试继续受父调用额度和共享费用额度约束；开启费用上限时，每条路由须有明确费率，或为确实免费的接口配置 free: true。缓存输入按完整输入费率计，避免低估。

本地预算按本次运行/路由实例计算，不累计为供应商账户账单，也不跨 CLI 重启保存。它依赖填写的费率和容量；不能替代服务商账户硬限额。外部宿主自行注入的模型 Provider 的计费策略仍由宿主管理。

## 使用现有 Claude Code 配置

```powershell
.\x-bai.exe --claude-config C:/Users/baisha/.claude/settings.json --no-self-review run '你的任务'
go run ./cmd/xbai-eval --live --claude-config C:/Users/baisha/.claude/settings.json --output tmp/eval.json
```

只导入模型连接字段，不导入该客户端的工具、hook、bypassPermissions 或订阅登录缓存。可与 --config 的 runtime 等设置组合，LLM 部分由 Claude 设置替换。

本机找到的配置使用 Anthropic 兼容网关，模型标识为 glm-5.3-flash。该配置的真实联调 core 3/3，通过 9 次模型调用、10897 tokens；报告 tmp/eval-claude-settings-core.json。这是该配置的实际协议联调，未独立验证其物理后端为官方 Claude。

## 验证方式

Windows 可使用 scripts/verify.ps1，Linux 使用 scripts/verify.sh；也可直接运行 go test ./...、go vet ./... 与关键包 go test -race。

新增覆盖：真实子进程强制退出后的恢复、运行锁与暂停、副作用结果重放与核对、完整排队→子任务→独立修改→合并流程、重叠冲突与后续编辑保护、模型路由独立凭据/父预算/部分流禁止切换、费用预留、跨模块 AST 与原始位置。

外部联调默认跳过，须由操作者显式启用环境变量：

- XBAI_LIVE_CLAUDE_SETTINGS：已有 Claude Code 设置，按其中模型连接。
- XBAI_LIVE_GEMINI_CONFIG：选中 provider google 的 agent YAML。
- XBAI_LIVE_MCP_CONFIG 与 XBAI_LIVE_MCP_SERVER：已授权外部 MCP OAuth 服务，仅初始化/列工具，不调用工具。
- XBAI_SANDBOX_TEST_WORKER：工作区外的可信 Linux worker。
- XBAI_SANDBOX_TEST_IMAGE：预加载的 Docker 测试镜像；Windows 可用 wsl-docker 后端。

本机 Docker 已通过文件写入、UID 65534、no-new-privileges、无外网接口及 cgroup 256 MiB 上限实测。Docker Hub 拉取超时，验证使用本地导入的最小空镜像与只读挂载 worker，不代表镜像已包含 Python、Git 或 shell。Bubblewrap 使用 WSL 中已安装的运行环境。

Gemini 与外部 OAuth 缺少本轮可用服务配置，线上测试保持未执行，已有本地 HTTP/SSE 协议和故障测试。

技术参考：[Python ast](https://docs.python.org/3/library/ast.html)、[esbuild API](https://esbuild.github.io/api/)、[goja parser](https://pkg.go.dev/github.com/dop251/goja/parser)、[Docker run](https://docs.docker.com/reference/cli/docker/container/run/)。
