# Android APK / DEX 分析接入

LANSU 已内置本机 asc-go 的 Go 分析引擎。源码在 mobile/engine，使用本地模块
lansu/mobileengine；根 go.mod 通过本地 replace 引用，不拉取远程 asc-go。
原始项目 F:/111/cursor/asc-go 保持原样，运行新版 LANSU 不依赖该目录或 ascgo.exe。

## 使用入口

侧栏 **Android 分析** 提供任务选择、APK/DEX 上传、后台执行队列、真实导出进度、
取消、历史报告、类/引用到源码跳转、行号定位和产物下载。应用权限、组件与 Manifest 可展开查看。
历史报告从任务目录读取，重启后仍可查看；正在运行的后台工作不会在重启后自动恢复。

在任务或会话中上传 APK/DEX，然后让 Agent 分析 uploads/ 下的文件。
worker、planner、mainagent、pentest 默认关联五个内置工具与 android-analysis 技能。
工具按需发现，用户在工具管理中禁用或修改绑定后，普通启动保留设置。

| 工具 | 能力 |
| --- | --- |
| android_inspect | 包名、版本、Manifest、权限、组件、DEX 与类数量 |
| android_list_classes | 类名过滤、分页与真实总数 |
| android_get_class | 单类 Java 反编译及完整 class.java 文件 |
| android_find_refs | 字符串、类型、方法、字段的引用检索 |
| android_export_sources | 按应用包或类名过滤导出 sources.zip，可选包含第三方库 |

静态结果可继续通过当前任务的资产、事实和 Capx 工具验证与关联。
字符串、旧接口或反编译结果本身不等于漏洞已证实。
当前宿主导出格式为 ZIP；原版独立 CLI 和 GUI 不作为 LANSU 的运行入口。

## 文件与执行

输入必须在当前任务或会话工作区内。文件访问使用 os.Root 约束路径；
模型不能传 task_id 或指定其他任务的输出目录。
任务归档/删除期间的写入门禁、任务操作计数和现有工作区归档机制继续生效。

分析前生成私有输入快照并计算 SHA-256，避免分析途中替换文件改变证据来源。
完成输入快照后的分析会生成 analysis/android/<id>/report.json，
Java/ZIP 也存于同目录；输入快照在操作结束后移除。
报告保留输入相对路径、字节数、SHA-256、操作结果、错误与截断信息。
另保存完整规范化请求、由实际引擎源码生成的版本摘要，以及 Java/ZIP 产物的大小和 SHA-256。
方法降级和类/方法警告会汇总成结构化字段；报告状态为 partial（部分成功），不能作为全量成功。
工具内联 Java 预览上限 16 KiB，完整输出读取 class.java；引擎的其他截断也如实保留。
失败或取消会清理本次不完整的导出，保留失败报告。

引擎代码编译进 LANSU。宿主启动同一可执行文件的 -android-analyze 子进程，
通过 JSON stdin/stdout 执行 embedded.Execute；该入口不打开数据库或启动服务。
普通操作最长 2 分钟，导出最长 10 分钟；取消会终止子进程。
每个宿主最多同时运行两个分析子进程，单个输入上限 1 GiB。
排队与快照阶段也计入上述超时，获得宿主名额后才复制输入。
DEX 单条目上限 256 MiB，Manifest 上限 16 MiB，参与解析的 ZIP 条目累计上限 512 MiB，
ZIP 条目数上限 100,000。导出 ZIP 上限 128 MiB，生成的 Java 累计上限 512 MiB、单类上限 32 MiB。
Windows 子进程使用 Job Object 约束到 1 GiB 内存并随宿主句柄关闭终止；Linux 每 50 ms
检查 RSS，超过 1 GiB 则终止。Go 内存目标为 768 MiB；其他平台仅有 Go 软目标与解析/输出配额。
运行反编译不需要 Java、Python、Node、JADX 或原版 ascgo.exe。

## HTTP 与配置

已登录客户端可调用：

POST /api/tasks/<task_id>/android/analyze

请求示例：

~~~json
{"action":"inspect","path":"uploads/app.apk","limit":20}
~~~

action 支持 inspect、list、class、refs、dump。
后台接口：POST /api/tasks/<id>/android/jobs 创建工作，GET 同路径列出当前宿主队列，
GET /jobs/<job_id> 读取状态，POST /jobs/<job_id>/cancel 取消，GET /android/reports 读取最近 50 份历史。
query、class、kind、offset、limit、all 对应上述原生工具参数。
输入使用现有 /api/chat/upload?scope=task&id=<task_id> 上传，
报告与导出可通过现有工作区文件功能查看和下载。

scripts/configure-android.ps1 或新版程序的 -configure-android
只注册工具和技能关联，不启动任务或重启应用。
本机已执行注册并核对四个角色的默认绑定。
构建产物为 dist/lansu-capx.exe，通过 start-capx.bat 启动新版后供新的 Agent 运行使用。
本次没有启动应用、恢复任务或操作手机。

## 源码与验证

内置 embedded 与 internal/{apk,axml,decompile,dex,findrefs,output,scan}，
以及对应测试和样本。原说明保存在 mobile/engine/UPSTREAM_README.md，
逐文件原始与本地哈希见 mobile/engine/SOURCE_MANIFEST.json。

原项目声明 Go 1.27.2；当前引擎源码在 LANSU 的 Go 1.26.10 工具链下兼容，
本地模块使用 Go 1.26.10，已实际编译并运行引擎全包测试验证。

验证已完成：

- 内置引擎全部测试包通过。
- 真实 APK 的五项操作在新版 Windows 可执行文件中通过，Java/ZIP 可读取，原 APK 哈希不变。
- 独立 PostgreSQL 测试库中的任务 HTTP、Agent 调用、任务归属与用户禁用设置保留测试通过。
- 会话文件归属、越界/符号链接、错误 DEX、取消后清理及子进程超时测试通过。
- server、agent、cmd/lansu、mobile、recon、capture 回归通过，mobile race 检查通过。
- 解压体积/导出写入配额、排队超时不复制输入、结构化部分成功、报告参数/产物哈希、后台取消及历史接口测试通过。
- 新页面 TypeScript 与静态构建通过；无任务状态在独立本地预览中完成视觉检查。

未使用用户手机或私人 APK 进行测试；样本来自原项目 testdata。
