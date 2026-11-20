# LANSU

目标驱动协作，证据验证结果。LANSU是本地部署的智能安全工作空间。

![LANSU](web/public/logo.svg)

## 工作空间

- **工作总览**：任务进度、资产、风险发现、执行动态与模型连接。
- **任务空间**：目标、计划、Agent 执行、暂停/恢复、归档和证据关联。
- **智能体编排**：共享调度、子任务、角色权限、验收、取消与会话恢复。
- **模型连接**：Anthropic、OpenAI Chat、Responses 和 Google Gemini。
- **资产信息收集**：AssetX 自有资产库与 cehui 测绘 MCP，按技能加载域名、子域、端口和指纹查询工具。
- **Android 静态分析**：源码内置的 APK/DEX 解析、Java 反编译、交叉引用与任务产物导出。
- **漏洞验证**：候选留存、实际证据校验、独立复核、按条件和期限抑制误报；[流程说明](FINDING_VERIFICATION.md)。
- **研究流程与 API 测试**：任务内功能/case/链路/恢复记录、按需技能资料与源码内置 APITest；[对接说明](RESEARCH_WORKFLOW_INTEGRATION.md)。
- **运行与隔离**：本地工具沙箱、并发限制、审批及执行状态。

界面使用新的LANSU标识、深青导航、浅色工作区与统一的布局和组件样式。
所有统计来自实际接口；演示模式明确标注“演示数据”。

## 本地启动

Windows 可双击 `start.bat`，默认地址为 **http://127.0.0.1:18790**。也可运行
`powershell -ExecutionPolicy Bypass -File ./start-local.ps1`；重复启动会复用已运行的服务。
脚本优先使用已有配置或数据库连接环境变量。未配置时会创建独立本地配置和随机数据库密码。
本机已经准备好 WSL PostgreSQL，数据保存在 `/home/lansu-local/pg-data`，与回归测试库分离。
其他机器自动准备本地数据库需要 WSL/Python 以及首次提供的 `-PostgresSeed` PostgreSQL 安装目录，
也可在 `config.json` 中配置已有 PostgreSQL。启动日志位于 `data/runtime/`。
新数据库首次使用需要在页面设置登录密码，再配置模型连接。

构建产物：`dist/lansu.exe`。隔离执行还需要同目录的 Linux Worker。
数据库使用现有 `config.json`，或环境变量 `LANSU_PG_DSN`。
账号名称为 `LANSU`，沿用数据库中已有密码；旧浏览器登录需要重新登录。

```powershell
.\dist\lansu.exe -data .\data -proxy ""
```

新增源码内置的抓包工作台，入口为 **工作空间 → 抓包工作台**，包含 Capx 核心与完整采集控制台。
`-proxy ""` 关闭启动时的自动监听；可在工作台手动启动。设备和驱动能力取决于本机环境，见 [对接说明](CAPTURE_INTEGRATION.md)。
子任务和沙箱入口：**系统设置 → Agent 运行与隔离**。

AssetX 与测绘 MCP 的源码已内置，独立 Python 环境与本机凭据引用的准备方式见
[信息收集接入说明](RECON_INTEGRATION.md)。配置接入命令使用 `dist/lansu.exe`，
不会启动任务或重启应用。

上传 APK/DEX 后，Agent 可直接使用内置工具分析；输入哈希、报告与 Java/ZIP 产物归属当前任务或会话。
源码、接口及验证说明见 [Android 分析接入](MOBILE_ANALYSIS_INTEGRATION.md)。

## 构建

```powershell
Push-Location web
npm.cmd ci
$env:NEXT_EXPORT = '1'
.\node_modules\.bin\next.cmd build
Pop-Location
# 将旧的生成资源移到备份目录，再复制完整的新导出，避免混入旧文件。
if (Test-Path server/webui/dist) {
  Rename-Item -LiteralPath server/webui/dist -NewName ('.dist-before-' + (Get-Date -Format yyyyMMddHHmmss))
}
New-Item -ItemType Directory server/webui/dist -Force
Copy-Item web/out/* server/webui/dist -Recurse -Force
go build -tags embedui -o dist/lansu.exe ./cmd/lansu
```

内核源码内置于 `kernel/`（`module xbai`），主模块为本地 `module lansu`。
实际执行路径为 `xbai/session` → `xbai/harness.Runner`，模型、工具、审批、记录与上下文归档均使用 xbai 原生实现。
Norma SDK 执行源码已退役；旧配置和记录通过显式数据解码保留。详见 [迁移验收](NATIVE_MIGRATION.md)。

```powershell
go test ./agent ./config ./selfupdate ./cmd/lansu
Push-Location kernel
go test ./...
Pop-Location
```

需要数据库的业务测试应连接独立测试库，串行运行测试包以避免共享夹具互相清理。
内置能力及验证说明见 [EMBEDDED_KERNEL.md](EMBEDDED_KERNEL.md)。

## 部署与迁移

- 程序名、发布包、容器服务、模块路径、账号和浏览器存储使用 LANSU 命名。
- 新环境变量使用 `LANSU_` 前缀；旧部署环境变量由只读兼容层迁移，新名称优先。
- 保留已有数据库、数据目录、配置和技能。没有重建或重命名业务数据库。
- 默认镜像为本地 `lansu:local`，不声明尚未发布的镜像或下载地址。
- 本地构建不绑定上游更新源，避免一键更新覆盖定制版本。
  正式发布可在构建时通过 `-X lansu/selfupdate.Repo=owner/repository` 固定自有发布源。
- Docker 隔离镜像可使用 `Dockerfile.sandbox` 构建；默认不启用沙箱。
- TSecBench 托管评测镜像使用 `Dockerfile.bench`，复用现有 Agent 并自动启动私有数据库、取题和提交；构建、导出及运行时配置见 [托管部署说明](TSECBENCH_DEPLOYMENT.md)。

品牌迁移说明见 [BRAND_MIGRATION.md](BRAND_MIGRATION.md)。

## 来源与许可

这是重新设计和独立维护的衍生版本，不将上游源码视为独立原创。
上游来源及原始项目名称保留于 [UPSTREAM_NOTICES.md](UPSTREAM_NOTICES.md)。
主项目遵循 [AGPL-3.0](LICENSE)；内置内核的第三方声明见
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md)。

请仅在明确授权的范围内使用。
