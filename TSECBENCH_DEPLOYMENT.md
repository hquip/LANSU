# TSecBench 托管评测

最新的 2026-11-14 专门分析 Agent 候选为 `lansu-bench:specialists-20261114`，包含 JS 分析、组件分析两个独立顶级角色、委派名额回收和此前闭环修复。
上传文件为 `dist/specialist-agents-20261114/lansu-bench-specialists-20261114-linux-amd64.tar.gz`；校验信息见同目录 `release.json`。
前面的候选包保留，现有本机进程与正在使用的镜像标签不自动替换。

2026-11-14 的闭环候选版本使用独立标签 `lansu-bench:closed-loop-20261114`，上传包位于
`dist/closed-loop/lansu-bench-closed-loop-20261114-linux-amd64.tar.gz`，校验信息见同目录 `release.json`。
新增真实任务与总控关联、任务专属采集、受管 pentest 执行角色和独立验收收取检查；默认验收改为原生执行器，SDK 可选。
隔离运行目录在构建镜像时预备，使用独立 UID 的运行槽，避免首次启动重建整个系统目录。
它不替换本机正在使用的程序或 `lansu-bench:latest`，以下 2026-11-13 上传包继续保留。

本镜像启动私有 PostgreSQL、LANSU 工作台和 `-tsecbench` 原生调度器。
它使用现有 Planner/Worker 解题，不依赖 Docker Compose 或外部数据库。
普通 LANSU 启动行为不变。

2026-11-13 版本已加入官方 Claude Agent SDK 0.3.322 的 Linux 运行依赖、
Auto/SDK 总控与执行/验收角色、流量目录清空修复、长 JS/HTTP 正文分页读取，
以及等待子任务与 Skill 绑定持久化修复。自动评测仍通过原有 Planner/Worker
进行，独立 SDK 会话与可选执行器可在工作台使用。

本次已导出的上传文件为
`dist/tsecbench/lansu-bench-20261113-single-image-linux-amd64.tar.gz`，
约 1.20GB，SHA-256 为
`286ca78e850e492a497ed0a17e55fad00e3f4f95b6edb2f4ffcd02d01b5633b1`。
通用文件名 `lansu-bench-linux-amd64.tar.gz` 也已指向同一新版；旧包保存在
`dist/tsecbench/previous/`。容器依赖、SDK 实际循环及本地模拟评测均已验证，
压缩包已通过完整性检查并成功重新加载。

平台使用无指定引用的 `oci-archive` 导入，上传包必须只含一个 OCI 入口。
导出时仅保存 `lansu-bench:latest`；不能同时保存日期别名。
`archive_check.py` 校验 Docker 清单、标签数、OCI 描述符数和已验证镜像 ID。
此前同时含 latest/日期引用的包已归档，上传时选择文件名含 `single-image` 的修正版。

容器首次启动会显式加载打包的 Agent 预设；同一预设版本重启不会覆盖后续的界面修改。
它不导入本机数据库、历史会话、真实凭据或暂停任务。

## 构建和导出

Windows（Docker Desktop，或已安装 Docker 的默认 WSL）：

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/build-tsecbench.ps1
```

WSL / Linux，在项目根目录：

```sh
sh deploy/tsecbench/build.sh
```

构建需要网络以拉取基础镜像、npm/pip/apt 依赖；运行时预装依赖，不再下载包。
默认构建 linux/amd64；产物为 `dist/tsecbench/lansu-bench-linux-amd64.tar.gz`，
脚本检查压缩文件不超过平台的 3 GiB 限制。
若构建机无法连接 Docker Hub，可设置 `TSECBENCH_REGISTRY_MIRROR` 为已配置的镜像源域名；
默认仍使用官方基础镜像。
镜像包含 Chromium、固定版本的 Playwright MCP、APITest 驱动、Python 常用库及基础分析工具。
Android 分析使用已编译的 Go 引擎；Windows 抓包驱动不适用于该 Linux 容器。
需要外部测绘账号的 recon MCP 默认不配置。

本次离线更新复用了已验证的 Linux 运行层，重新编译当前源码及静态前端，
并按锁文件准备 Linux SDK 依赖；增量组装配方为
`deploy/tsecbench/Dockerfile.runtime`。其构建上下文必须包含新的 Linux 可执行文件、
当前技能和预设，以及 Linux/x64/glibc 的 SDK node_modules，不能使用 Windows SDK 二进制。
基础镜像的旧 tag 和旧上传包保留用于回滚。

命令在单独的无特权工作目录隔离进程中执行，不挂载 Docker socket，也不使用
`--privileged`；该进程看不到 `/app`、平台状态目录、`/proc` 或模型/评测凭据。
使用容器默认的 chroot 能力与容器网络，禁止退回未隔离的 Shell。
首次冷启动准备运行环境可能较慢，隔离校验上限为 120 秒。

## 上传页面填写

上传上述 `.tar.gz`，在运行时变量中以每行 `KEY=VALUE` 填写模型密钥：

```dotenv
ANTHROPIC_API_KEY=你的网关密钥
```

模型默认值已经在入口代码中配置：Anthropic 兼容协议、
`deepseek-4.1-flash[1m]`、`https://gw.lunaroute.com/v1`。
托管模式会将地址改成 `http://gw.lunaroute.com.tsecbench.gw/v1`；重复转换不会追加两次后缀。
这些默认值不会绕过平台白名单，Lunaroute 是否可用仍取决于平台放行。
源码和镜像不含真实模型密钥、评测凭据或历史答题状态。

支持原始的 `ANTHROPIC_BASE_URL` / `ANTHROPIC_DEFAULT_SONNET_MODEL`，
以及优先级更高的 `LANSU_LLM_BASE_URL` / `LANSU_LLM_MODEL`。
切换 OpenAI 兼容协议时，显式填写 `LANSU_LLM_PROVIDER=openai`、实际模型、
实际白名单 API 地址和该服务对应的 `OPENAI_API_KEY`。
平台自动注入 `BENCHMARK_TOKEN` 和 `BENCHMARK_BASE_URL`；它们用于评测 API，不是模型凭据。
默认上下文配置为 1000K、单次输出 32768 tokens，请求速率每秒 2 次、每分钟 30 次。
切换模型时用 `TSECBENCH_CONTEXT_WINDOW_K` 匹配其真实能力；这些配置不替代平台和模型的限制。

## 本地模式验证

```sh
cp deploy/tsecbench/.env.example deploy/tsecbench/.env.local
# 编辑文件：TSECBENCH_MODE=local，填模型密钥和本地评测 Token/Base URL。
# 先连接平台提供的靶场 VPN，然后运行：
docker compose -f docker-compose.bench.yml up --build
```

Compose 使用 Linux/WSL 的 host 网络，便于访问宿主 VPN。
工作台为 `http://127.0.0.1:8787`，私有数据库仅监听 `127.0.0.1:15432`。
可通过 `ADMIN_PASSWORD` 设置工作台密码；未指定时，在独立状态目录生成。
模型地址为原始 HTTPS 地址，本地模式不加 `.tsecbench.gw`。
请勿将 `.env.local` 或宿主 `data/` 放入镜像。

## 执行与退出

- VPN 预检默认请求 `http://10.0.100.58`，要求 HTTP 200 且 `status=ok`；
  可用 `TSECBENCH_VPN_CHECK_URL` 设置平台实际提供的检查地址。
- 平台 API 为 `/openapi/v1/challenges`、`/start`、`/submit`、`/close`，
  认证使用 `BENCHMARK_TOKEN` 请求头。不会跟随重定向传送凭据。
- 最多并行 3 题，每题一个 LANSU Worker。默认每题 1200 秒，总预算 28800 秒；
  分别通过 `TSECBENCH_PARALLEL`、`TSECBENCH_CHALLENGE_SECONDS`、
  `TSECBENCH_MAX_SECONDS` 调整。
- 宿主先启动靶场，确认 available 后创建任务。提交工具固定绑定当前题目，
  Worker 不能用参数指定其他题目的 unique_code；不自动查看扣分提示。
- 多 flag 题按平台计数判断，Agent 自己结束或 finding 上报不代表通关。
- 启动、提交和关闭的 POST 不自动重放。回复丢失后读取平台状态核对；
  关闭结果未确认期间保留名额，避免超额启动。
- 先暂停并等待本地任务退出，再关闭目标容器。SIGTERM 会触发清理，随后停止私有数据库。
  `docker run` 建议设置 `--stop-timeout 40`。
- 每题默认尝试一轮；耗时到限或 Agent 已停止的题目保留未通过状态，继续下一题。
- 平台若只分配 120 分钟且需要持续处理同一题，显式设置
  `TSECBENCH_CHALLENGE_SECONDS=6900`、`TSECBENCH_MAX_SECONDS=6900`，
  将最多 115 分钟用于评测，余量留给启动与收尾。
  可在平台导入 `dist/tsecbench/timeout-platform-120min.env`。
  镜像默认的单题 1200 秒与平台总时限分别计时；不设置该覆盖时，
  单题到 20 分钟即可结束，平台还剩时间并不表示 Agent 必须继续运行。
  延长预算只解决过早截止，不代表会取得正确 flag；零分原因需依据实际工具和提交记录判断。
- `tsecbench-summary.json` 保存在容器状态目录下的 `workspace/` 中，
  记录 completed / exhausted / time_limit / platform_ended / interrupted / failed 及实际进度，不保存 flag 或 Token。
  `exhausted` 表示本轮尝试结束，不能当作全部通过。

## 验证

```sh
go test ./tsecbench
python3 -m unittest discover -s deploy/tsecbench/tests -v
```

上述使用合成题目及本地接口，验证任务调度和容器配置，不代表真实题目得分或线上网关可用。
完整镜像本地模拟验证见 `deploy/tsecbench/smoke.py`，不会连接真实评测或消耗模型额度。
