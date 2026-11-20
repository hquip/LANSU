# xbai 原生迁移验收

2026-11-09：执行实现已迁移至 xbai，产品仍为 LANSU。
这次替换接口、协议和执行实现，保留历史数据读取；不以包重命名代替迁移。

| 范围 | 当前实现 | 验证 |
|---|---|---|
| 应用会话与事件 | `kernel/session` → `harness.Runner` | 工具 ID、取消、收尾、恢复、消费者中断 |
| 模型协议 | `kernel/llm` 原生四种协议 | 缓存/生成参数、签名、故障、部分用量 |
| 工具与审批 | 单一 `tool.Tool` / Registry + `permission.Rules` | 整批预检、默认值、硬拒绝、延迟工具 |
| 本地命令 | 原生 ProcessManager 与进程树 | 生命周期、后台/交互、真实隔离 Worker |
| Schema | 独立有界校验器 | 类型、组合、必需字段、额外属性、深度限制 |
| 压缩 | `contextview` 原生范围归档 + `compaction` | 原文恢复、保护消息、长历史评测 |
| 记录迁移 | `transcript` 显式旧 JSONL 解码 | 源文件不变、用量保留、中断结果补记 |
| 子任务 | `subagent` / `dispatch` | 单名额嵌套、只读继承、取消与用量归集 |
| 平台数据 | 保留现有 DB 与 API | 完整业务包的独立 PostgreSQL 回归 |
| 任务生命周期 | 新旧日志/分段、上下文目录 | 删除边界与归档恢复 |
| UI | LANSU 仪表盘与 xbai 上下文设置 | 静态导出与 TypeScript 检查 |

`kernel/host`、`kernel/noa` 已移出项目。
根模块与内核模块无 `github.com/Autumn-27/norma` 依赖或 `xbai/host/*`、`xbai/noa` 导入。
`noa_compaction`、旧 `noa` 配置/数据路径只保留为历史兼容；新设置使用 `xbai_context`，
SDK 使用 `context_backend: adaptive`。Norma 名称继续保留于历史来源及许可证声明。

验证结果与边界见 [EMBEDDED_KERNEL.md](EMBEDDED_KERNEL.md)：
内核全套、完整隔离数据库回归、相关竞态、真实 Docker 隔离和现有模型网关联调通过。
Gemini 无线上凭据，仅完成本地协议验证；不据此声称线上模型验证。
未新增抓包实现，未启动生产服务或修改生产数据库。

迁移前备份：`D:/Temp/baisha/lansu-before-native-migration-20261109.zip`。
退役源码备份：`D:/Temp/baisha/lansu-retired-norma-20261109/`。
