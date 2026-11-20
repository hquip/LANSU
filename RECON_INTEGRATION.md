# AssetX 与测绘 MCP 接入

信息收集优先使用 AssetX 自有资产库，再用 cehui 公网测绘索引补充。
域名、子域、IP、端口、服务指纹以实际返回为准；索引不是实时端口扫描结果，
平台 risk 标签不作为漏洞成立的证明。

## 源码和运行

- 原始来源：E:/src-6k-skill/claude/mcp-servers/assetx_MCP 与 cehui_MCP。
- 运行源码纳入 recon/sources，通过 Go embed 编入 LANSU。
- AssetX 使用 Python 标准库实现与共享 stdio_mcp.py，提供 11 个只读工具。
- cehui 提供 13 个工具；依赖在 data/runtime/recon/venv 中单独安装，版本与哈希由
  recon/requirements.lock 固定，不修改系统 Python 或原目录虚拟环境。
- 两个服务均由 LANSU 通过 stdio 启动，不新增 TCP MCP 端口。
- 运行时源码按内容哈希提取到 data/runtime/recon/code，不依赖原目录的 Python/JS 源码。

## 配置与凭据

scripts/configure-recon.ps1 准备独立依赖与本地配置；-SkipInstall 复用已安装依赖，
-Apply 将两个 MCP 注册到应用并执行只读连通检查，不启动任务引擎。
配置文件位于 data/runtime/recon/config.json，只保存解释器和环境文件路径。

默认沿用原 assetx_MCP/.env、cehui_MCP/.env，凭据不复制到源码、命令行或 MCP 数据库配置。
可用 -AssetxEnv/-CehuiEnv 指向其他私有文件；搬机器需重新配置这些文件和 Python 运行时。
每次启动仅加载对应服务允许的变量，显式环境覆盖优先，中文路径和 stdio 使用 UTF-8。

CLI：

- -recon-mcp=assetx 或 -recon-mcp=cehui：运行嵌入的 stdio MCP，不打开应用数据库。
- -configure-recon：更新 MCP 注册、角色和技能关联，不启动任务。
- -probe-recon：initialize、tools/list、AssetX /me 与 cehui list_engines。
  不查询目标、不触发多引擎 fan-out、不进行端口扫描或消耗测绘查询额度。

## Agent 分工

worker、pentest、planner、mainagent 关联 assetx/cehui 与 asset-intelligence 技能。
工具按技能延迟加载，先调用 Skill(name=asset-intelligence) 再按需发现 MCP 工具，
避免把全部工具 schema 长期塞进上下文。
运行时同时注入信息收集优先级指引，但不覆盖用户自定义 Agent 提示词。
用户后续禁用的服务和可见性在普通启动时保留；显式配置命令才重新启用默认关联。
已有其他 MCP 和 ScopeSentry 同步功能保留，不删除、不重写无关设置。

技能要求把实际结果通过当前任务的 insert_assets/record_fact 写回，保留来源、
observed_at 或仅有的 retrieved_at、分页状态、失败和权限缺口；不得编造最新存活状态。
IP/CIDR、端口、指纹使用对应引擎原生 DSL，不把 IP 当作 domain 搜索。

## 验证范围

本机已将两个来源注册到应用数据库，缓存 24 个工具，并核对四个角色的 MCP 与技能关联。
构建产物为 dist/lansu-capx.exe，使用 start-capx.bat 启动后供新建的 Agent 运行使用。
此次仅配置与验证，没有重启应用、恢复任务或改变正在运行的会话。

初始化与工具枚举验证了 AssetX 11 个、cehui 13 个工具。
AssetX 的 /me 只读检查通过；cehui 可读到已配置引擎状态。
这不代表所有第三方引擎的 key、额度或真实查询均已线上验证。
本次未给出目标，因此没有执行资产搜索或主动扫描。

配置注册、技能目录解析、源码并发提取、Windows 启动器与隔离数据库回归检查通过；
源码提取和 Agent 延迟工具的 race 检查通过。

源码来源清单：recon/SOURCE_MANIFEST.json，分别记录原始文件与内置文件的哈希。
本地配置、虚拟环境和可能包含旧凭据的 MCP 配置备份均位于已忽略的 data/runtime/recon。
