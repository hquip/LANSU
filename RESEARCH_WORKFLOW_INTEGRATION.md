# Research workflow、规则库与 APITest 源码对接

原来源：
- E:/src-6k-skill/claude/rules
- E:/src-6k-skill/claude/.claude/skills
- E:/src-6k-skill/claude/mcp-servers/apitest_MCP

原目录保留作来源校验。新版运行不加载这些目录中的代码、Node 依赖、Cookie 或会话。
默认本机 Node/Python 解释器仍是运行依赖，解释器不是编译进 Go 的一部分。

## 当前落点

| 内容 | 本仓库位置 | 接入状态 |
| --- | --- | --- |
| 研究调度方法 | skills/research-workflow | 新主入口，调度继续由现有主控/Planner/Worker 实现 |
| 原规则和技能资料 | research-workflow/references/library | 157 篇 Markdown，链接已重写，有来源哈希 |
| 原技能入口 | skills 下新增工作流与专题目录 | 10 个原技能映射为当前入口，另加 api-testing |
| 功能、case、链路、恢复事项 | db/research.go、server/research.go | 原生 Go、任务归属、版本更新与分页接口 |
| 签名向量、回环并发夹具 | research/signature.go、fixture.go | 原生 Go，普通运行不需要 Python/Node 辅助脚本 |
| 其余辅助源脚本 | research/sources/skills | 39 份源码归档并编译入包，默认不自动执行 |
| APITest 引擎 | apitest/sources | JS/Python 源码通过 go:embed 内置，保留原协议逻辑 |
| APITest 服务变更账本 | server/apitest_service.go | Go 数据库接口替代原 bin/research 外部依赖和 JSON 账本 |
| 本机运行依赖 | data/runtime/apitest | 独立 npm 依赖与解释器路径配置；不入源码 |

当前 skills 目录共 16 个主技能入口（含原有 5 个）。references 不注册成独立技能，
不把 157 篇资料整体加入提示词。具体角色的技能、工具开关仍保留用户已有设置。

## 如何使用

安全研究任务先按需加载 Skill(name=research-workflow)，读 research_get_overview，
复用稳定 key 和当前任务的业务/证据记录，再选择专题。

新建 research_save_* 传 version=0；更新先 research_get_item 取版本，传完整 payload。
宿主从执行上下文取 task_id，不接受模型通过参数更换任务。
事实、资产、意图和漏洞仍用现有原生工具，不建立重复的权威库。

- feature：purpose、normal_flow、actors、constraints、sources、unknowns。
- case：feature_id、intent_id、hypothesis、expected、observed、fact_ids、finding_id。
- chain：既有 case 的 steps(case_id, provides, consumer)，状态只描述研究工作。
  verified_steps 动态读取当前 finding 确认状态，不表示整条消费关系已证明。
- service_change：action、destination、side_effect、rollback_plan、cleanup_due_at。
  applied/restored/closed 需真实本任务 command_ids 和 observed，仍须核对业务终态。

blocked 必填 blocker/resume_condition。结构检查、closed/reviewed 和计数不等于安全覆盖，
不能代替 report_finding、验证材料及独立复核。零确认漏洞是有效结果。

## 资料按需读取

Skill 新增 reference、offset、limit：
- 只读当前可见技能内的 Markdown。
- 共享库通过技能显式声明的 reference_aliases.library 访问。
- 别名必须留在配置技能根内的 references 目录，拒绝越界、私密配置与符号链接逃逸。
- 默认一页 8 KiB、最多 32 KiB，UTF-8 字符边界与 next_offset 正确保留。
- 每次参考读取仍保留父技能的当前宿主契约，避免续跑只剩旧资料指令。

示例：
Skill(name=sql-injection, reference=library/skills/sql-injection/SKILL.md, limit=8192)

旧 CLAUDE 全局规则、桌面目录、永久偏好、ledger-write、CloakBrowser 和固定端口不会自动
成为当前策略。未迁入的外部设施按缺口处理；不能因资料存在就宣称 DNSLog、DOCX
或浏览器特殊入口已配置。正式报告与截图须使用真实可用工具和真实产物。
导入资料中的旧能力说明属于参考数据，原生工具 schema 和当前任务范围优先。

## 原生辅助逻辑

LANSU -research-helper=sign 从 JSON stdin 读固定格式向量。
mode 明确为 md5 或 hmac，不自动猜目标协议；私钥只通过 LANSU_SIGNING_ 前缀的环境变量引用，
默认 LANSU_SIGNING_KEY，不接受 plaintext secret 参数，也不回显私钥。

LANSU -research-helper=race-fixture 只允许字面量回环 HTTP URL，
count=1..16、timeout_seconds=1..30；普通并发，不是 HTTP/2 单包释放，
不跟随跳转，不自动判定漏洞。源码来源里的同名 Python 例子不再是运行入口。

-extract-research-sources 将维护用原始辅助源码导出到 data/runtime/research/sources/<hash>。
它不执行源脚本。归档不表示所有旧脚本已经完成运行适配或依赖安装。原生运行入口与维护源码通过研究账本的适配清单分别展示。

## APITest 与权限

本机握手枚举 59 个工具。worker/pentest 的 api-testing 技能按需解锁其已绑定工具；
数据库、队列、云及旧流量管理兼容入口在目录中保留，默认没有角色绑定，可在工具管理中按需配置。
旧 trafficQuery/trafficGet/CyberStrike 兼容接口不是 LANSU 内置 Capx，默认使用当前 capture_* 工具。

每次连接根据真实 task/session 建立工作区、会话根和工具允许列表。嵌套 batch 仍受同一允许列表限制。
没有上下文的检查连接只允许枚举和本地分析，不能发目标请求。
Python 的文件辅助函数固定到真实任务根，context.taskRoot 不能改写归属。

任意 Python 执行不是 OS 沙箱。启用系统执行沙箱时，宿主 executeWorkflow 和
executeServiceChange 会被拒绝；显式禁用宿主执行的 MCP 配置也保留。
网络型 MCP 是单独服务能力，不能把执行器网络设置当成所有外部 MCP 的统一网络策略。

普通 default 会话按连接隔离；显式 sessionId 可在同任务/账号场景续用，不能跨任务共享。
保存本地会话不证明目标仍认可登录。没有复制源项目登录态或密钥。

recordServiceChange/executeServiceChange/updateServiceChange 改用原生 research_items：
- planned 在 dispatch 前原子转为 unknown，记录失败不执行。
- 已提交、未知或完成的同一 change_id 不自动重放。
- 执行成功不是业务激活/计费成功，终态需观察与执行记录。
- 旧 ledgerPath/taskRoot 不决定写入路径，不再写第二份 feature-ledger.json。
- 取消传播到嵌套批量调用，未派发项不在取消后继续执行；已发请求不承诺回滚。
- 普通 HTTP 探测保留原输入位、业务副作用声明、请求预算与候选/信号语义。
  这些输出仍要经过 LANSU 独立复核，不能绕过确认门槛。

## 准备与启动

当前机器依赖已从本地安装包准备，未安装到系统 Node/Python：
scripts/prepare-apitest.ps1

无原目录时，脚本使用本仓库 package-lock 和已有本地依赖；依赖缺失则需正常 npm ci 安装。
Node/Python 路径仅写在 data/runtime/apitest/config.json，不保存凭据。
运行代码由可执行文件提取到 data/runtime/apitest/code/<hash>，不从 E 盘启动。

-probe-apitest 仅 initialize/tools/list，不打开业务数据库、不启动任务、不测试真实目标。
正式新版首次启动从内置 59 项目录注册 APITest、研究工具与角色技能，并执行新增表迁移；协议检查异步执行，15 秒超时。
保留已有禁用状态与自定义绑定，替换非托管旧 MCP 配置前保存私有备份。

构建为 dist/lansu-capx.exe，使用 start-capx.bat 启动。此次未重启应用或切换业务库。

## 验证

- 原生签名向量、回环预算与取消、Windows 并发源码提取、技能目录与资料链接检查。
- Skill 角色可见性、共享库别名、UTF-8 分页、越界与符号链接保护。
- APITest stdio 的 59 项枚举，实际回环 HTTP、嵌套调用工具开关、变量/持久会话隔离，
  taskRoot 改写被拒与系统沙箱阻止宿主执行。
- 独立 PostgreSQL 的研究记录归属、版本冲突、链路不能自我确认、终态证据与归档恢复。
- 原生 MCP → Go 账本 → Python 的真实本地链路：先记再执行、未知不重放、
  本地清理及实际执行记录引用。没有开通外部服务、计费或使用真实第三方凭据。
- 真实数据库、消息队列、云账号与外部 DNSLog/报告生产设施未做线上联调。

最终检查：Go 主模块业务回归、研究/验证/归档 race 与内核 Skill race 均通过；
原生 MCP → Go 账本 → Python 端到端夹具通过；APITest 的 128 项本地源码回归通过。
旧上游回归的目录名断言与分派函数提取已适配当前内置布局和取消参数，保留实际行为断言。
已编译待启动的 dist/lansu-capx.exe，原 dist/lansu.exe 哈希保持不变。

## 2026-11-11 补齐项

- 额外工具 allowlist 与角色权限取交集；空数组拒绝全部，格式错误失败。
- 日志 action 在落库前校验。原生及通用账本的 closed 都需要清理完成、没有剩余计费和实际执行证据，不能仅修改 operation_status。
- /api/apitest/runtime 区分运行配置、MCP 启用偏好、后台协议检查及最终是否生效。配置采用临时文件原子替换。运行开关影响新连接，当前连接不强制终止。
- 协议检查成功后解析数据库、MQ、gRPC 与云驱动路径；只证明本机依赖可解析，不加载账号、不访问服务，不标记真实服务连接成功。
- /function/research 提供任务账本分页、详情/创建/编辑、CAS 冲突检查、链路步骤跳转、受阻原因和恢复条件。结构化内容采用 JSON 编辑，保存账本不执行业务动作。
- dnslog_observe 使用 Go 原生客户端，凭据优先环境变量，其次私有文件引用；观察配置位于 data/runtime/observations/config.json（base_url/env_file）。没有将 .env 或密钥复制到仓库。只访问固定 HTTPS 观察平台，10 秒超时、1 MiB 响应上限、没有重试或跟跳；回连输出 not_assessed。redirect 可能分配临时资源，返回异常须先核对，不能自动重放。
- export_finding_docx 生成通用原生 OpenXML 文档，不依赖 Word/Python。要求当前任务 confirmed、报告证据版本和验证版本匹配；旧报告需先经 Reporter 更新。只读取任务内 PNG/JPEG（单张 10 MiB、合计 32 MiB、30 张上限），拒绝外部/越界/缺失图片，返回产物路径、SHA-256，不自动提交。增加 report_verification_version，旧归档恢复为 -1。
- 报告模板统一替换为 v-yun/vuln-report-skill，固定提交 2a61c05510ba9133cd690226c30d5172b233f3e6。旧平台资料、配套源代码、独立技能和查询入口已删除；启动迁移清除旧托管工具与技能绑定。详细接入见 REPORT_TEMPLATE_INTEGRATION.md。
- 原生签名、回环夹具、DNSLog 与固定模板 DOCX 有明确入口；设备截图、浏览器现场采集和其他辅助源码按清单注明条件。准备资源不等于已执行检查。

本轮验证包含：原生 DNSLog 回环协议夹具（不发真实平台请求）、脱敏、预算与不跟跳/不重试；DOCX ZIP/XML、图片关系和任务边界；研究权限/账本/导出门槛；独立 PostgreSQL 与 native MCP→Go→Python 链路，以及前端类型/静态构建。线上 DNSLog、云账号、消息队列与供应商真实计费终态仍未联调；资料和界面没有把它们标成已验证。

## 主控与 Worker 的深入验证

本轮只改任务规划/执行流程，独立 pentest 对话保持原流程。
Planner 的 add_intent 支持业务目的、正常行为、权限/数据流/状态边界、可证伪假设、对照验证计划与完成条件；
这些字段随原意图下发并持久化，批量派发也保留。
Planner 优先接续有实际证据的未决问题，按真实产出串行推进业务链，不能把版本、报错、一次异常或索引命中当成验证完成。

Worker 新增 get_investigation_progress / save_investigation_progress。
完成前需记录业务模型、假设的预期/观察、正常对照、替代解释和当前意图的实际工具证据引用，
并逐项回应已派发的 completion_criteria。未解决项保存 continue 与下一步/预期；受阻保存 blocked 与恢复条件。
未知/其他意图证据、失败或尚未结束的工具调用、单纯记录结论的工具不能用于完成验收。
已有验收后又出现新工具结果时，需重新复核；正常结束的文本本身不再足以使意图 done。

停止前最多补两次进度提醒，预算收尾不再由这层提醒启动验证。
有效 continue 且有不同的实际结果指纹时，同一意图最多自动续跑两次，复用其稳定会话和检查点；
不创建新目标，不改变任务范围、总期限、原始工具权限或业务操作的未知结果处理。
相同结果、缺有效检查点、暂停/删除/任务收尾、达到次数上限时不自动续派，交给现有调度判断。
这些计数控制的是重启次数，不是用调用次数衡量研究深度。

检查点位于当前 intent payload.investigation，沿现有归档/恢复链保留；
Planner 态势只带精简摘要，完整假设和验证记录通过 node_detail 读取。
两个工具遵循原工具权限配置，被管理员禁用时不会绕过禁用去强行调用。
validated 表示过程记录、当前工具结果引用和完成条件结构通过验收，不表示业务推理必然正确、
漏洞已经确认或目标没有问题；漏洞仍须经过原有独立复核。缺身份、权限或环境条件时不得伪造结论。

本轮验证：主模块完整业务回归通过；任务调度、进度验收与内核会话竞态检查通过。
独立测试库中的本地业务 HTTP 夹具验证了正常入口拒绝与另一消费路径返回同一私有对象的对照；
带真实持久会话的同意图续跑能够复用检查点与原始成功结果，不重复发送此前探测。
另覆盖了虚构/其他意图证据、缺对照、未回应完成条件、新结果使旧验收失效、保存失败、
相同结果停转、续跑上限、暂停不重开、预算收尾不继续提醒以及历史失败结果不充当证据。
这些是本地夹具与协议流程验证，没有启动用户的真实目标测试。

## 未结事项持续追踪与任务收尾

统一清单直接投影当前任务的 intent、case、chain 和业务恢复记录，不建立第二份研究事实库。
research_list_pending / GET /api/tasks/{id}/research/pending 提供全量计数、稳定事项 ID、版本和游标分页，
不受最近 300/12 条或冷摘要限制。主控每轮收到待决摘要，完整内容按游标读取。
执行中、已交接、待接收结果、真实等待、明确暂缓分别展示；已登记问题在等待或暂缓后仍可查。

research_dispatch_pending / POST /api/tasks/{id}/research/pending/dispatch 的动作：
- handoff：提供真实输入事实或来源执行证据、消费契约及接管者。推荐 new_intent 原子创建接管意图，
  与输入契约、来源血缘在同一事务提交，避免工作提前被领取。已有接管者必须尚未执行。
- resume：后继意图有效完成后，来源意图接收带来源标识的结果再继续核对，不能直接宣布整链结束。
- ack_blocked：记录真实阻塞的恢复条件；它不是验证通过。
- defer：明确暂缓理由并保留事项。不能用此动作跳过业务恢复/计费核对。

交接遵循当前任务与资产限制，拒绝跨任务、依赖环、无输入、重复或过期版本。
暂停中的来源意图不能被静默转派；待执行来源被交接时停止其原排队状态，避免双重执行。
case/chain 的结论仍由原账本接口核对更新，结束/撤回必须留实际观察或明确理由。
子意图完成不自动关闭上游分支。

两个任务 done 写入口在同一任务行锁下核对未结清单；创建意图、进度和研究记录也参与任务锁，
避免检查后又并发插入未结项。任务失败/超时按原期限结束，未结记录仍保留。
没有 open 目标但尚有未结事项时继续核对清单；结束写入失败不会再取消在跑工作。
显式等待/暂缓后可按已达成目标结束本次任务，这不表示所有分支验证成功。
旧版本已存在的“done+未完意图”不自动重跑，仍支持原排队/重跑入口处理历史数据。

未结来源及支持它的事实在冷图中保持可见；运行中意图不再受最近 300 条窗口影响。
检查点失效/未重新提交时保留上一份具体问题、假设、条件和下一步，标记 review_required，
不拿通用提示覆盖具体交接。禁用验收工具会记录 blocked 并停止新探测，不再静默降级成完成。

研究账本新增“深入链·未结事项”面板，显示上述状态并支持受控交接、接收、等待和暂缓。
它追踪已记录事项，不证明模型已发现所有可能链路；漏洞确认仍使用原独立验证流程。

## 任务登录身份与跨 Worker 交接

“登录身份”页面按任务创建 A、B 等身份引用。可导入现有 Cookie/Bearer Token 或 Playwright storage state，
也可保存账号密码并配置同源登录接口。录入只准备资料；登录接口尝试、浏览器操作与校验均是显式动作。
原始登录态在数据库中以 AES-GCM 密封，绑定任务和身份 ID；Windows 密钥文件由当前用户 DPAPI 保护，
Linux 密钥文件使用私有权限。列表、模型工具结果和任务描述只用引用、实际账号/角色与状态。
身份不跨任务继承，也不随任务归档打包；撤销 LANSU 引用不会替目标站点执行注销。

身份校验要求只读探针提供实际用户标识；配置了预期角色时一并比对，并发送空登录态匿名对照，
避免公共页面、200 登录页或标签造成伪登录。验证窗口为五分钟或更短的 Cookie 到期时间。
账号不匹配、会话过期、探针失败不得继续冒用身份；业务 401 需重检，403 不自动注销身份。
认证请求只发到配置的相同源，Cookie 仍检查路径与安全属性，不跟跳、不自动重试。

浏览器使用本机启用的 stdio Playwright MCP，为每个任务/身份建立独占后台上下文，
采用 [隔离模式](https://github.com/microsoft/playwright-mcp#user-profile)，不接管用户现有 Chrome。
登录身份页面可打开登录页、填写已保存账号、截图扫码或输入一次性码；
目标源中的 HttpOnly Cookie 与本地存储导入后再做身份验证。SSO/CDN 额外源需显式配置。
手工认证仍由操作者完成；浏览器窗口有期限，任务暂停/结束或身份撤销后关闭。

主控分配任务只传 profile_id；Worker 通过 auth_list_identities / auth_verify_identity 核对实际身份。
auth_request、APITest httpRaw(auth_profile_id)、authMatrixTest(identities[].auth_profile_id) 支持该引用。
对照中的无引用项为匿名，不能再混入手工凭据；同一实际账号的两个标签不能当 A/B。
Python executeWorkflow 可调用 authRequest(profile_id,url,method,...,effect,basis)，原生代理按当前任务和同源检查，
受控写还需真实测试对象和恢复方案。该接口不返回原始登录态，也不绕过现有宿主代码许可或 OS 沙箱限制。
不含身份引用的旧 APITest 请求保留原接口；没有自动把其他测试工具或浏览器连接的凭据全量共享。

验证使用本地自有 HTTP、MFA、HttpOnly Cookie 夹具和隔离 PostgreSQL。
Windows Edge + 已安装 Playwright MCP 完成缺少一次性码未确认、完成认证、Cookie 导入及 API 复用；
原生 Python→Go 引用请求也通过。同账号混用、匿名伪登录、跨任务/跨源、过期与敏感字段不回显分别校验。
