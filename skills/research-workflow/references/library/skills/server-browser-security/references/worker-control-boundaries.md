> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 浏览器池、任务与控制服务边界

当渲染服务复用 browser/worker、承载多个用户或暴露 Browserless、Selenium、CDP、Playwright 控制服务时读取。目标是核业务隔离与控制能力的归属；浏览器进程复用、服务名称或默认端口本身不构成漏洞。

查证日期：2026-10-17。文中的产品行为依据官方资料，不能替代目标发行版、部署配置和业务授权证据。

## 先分清验证层级

同一假设可在不同层级推进，但各层结论不可互相冒充。先选当前材料足以支持的层级，不为补齐矩阵自动访问服务。

| 层级 | 可审内容与允许动作 | 能支持的结论 | 不能据此声称 |
|---|---|---|---|
| 配置/源码审计 | 路由与反向代理、启动参数、身份中间件、队列与租约实现、profile/临时目录分配、对象 key、日志模板、部署清单 | 某条边界在源码或声明配置中存在、缺失或仍未知；`validation_level` 可为 `static`，源码根因充分时 `finding_status` 可为 `source-confirmed` | 实际运行配置一致、线上可达或跨租户效果已发生 |
| 离线夹具 | 自建或隔离副本中的确切版本、两个自有身份、合成任务与随机标记；可按夹具设计触发超时、取消或进程退出 | 该实现和夹具配置下的允许/拒绝、残留与竞态结果，记 `local_harness` | 生产实例相同；合成崩溃等于可利用内核漏洞 |
| 实际服务验证 | 仅在已有授权范围内，用两个测试身份及它们新建的会话、任务和产物走正常接口 | 授权范围内的实际身份、对象和能力边界，按证据记 `client` 或 `backend` | 未知会话可接管、全部租户受影响或控制面可达等于宿主执行 |

没有两个测试身份时，仍可审配置和源码；动态分支保留恢复条件。不得借“隔离测试”扫描公网端点、枚举未知会话、猜令牌或读取真实用户状态。

## 先定位谁在复用什么

从已有源码、部署和任务日志关联：调用身份/租户 → job 与 attempt/lease → worker 槽位及代际 → browser 进程及启动代次 → context/profile → page/target/控制会话 → 产物、下载、trace 与日志对象。记录每个 ID 由谁生成、在哪次授权检查中绑定、何时终止，以及哪些环节按设计共享。自有研究浏览器、目标服务的浏览器和公共页面不能混为同一来源。

至少写出以下不变量；若业务有意共享某层，明确共享主体和下层仍须隔离的对象：

- B 不能因获得一个空闲槽位、复用进程或知道 A 的对象 ID 而继承 A 的页面状态、控制能力、文件或日志。
- 只有当前 job、attempt 和未过期 lease 的组合可提交终态与产物；槽位后来归 B 所有，不会把 A 的迟到回调重新解释成 B 的结果。
- 任务终止先撤销页面与控制能力，再释放或隔离槽位；清理失败的槽位不能作为“干净”资源继续分配。
- 产物和日志在创建时记录不可变的租户/job/attempt 归属，读取、列举、下载、删除和分享分别执行对象级授权，不能从当前 worker 占用者反推归属。

Playwright 的新 BrowserContext 不与其它 context 共享 Cookie/cache，非持久 context 不把浏览数据写入磁盘；这不等于应用已隔离宿主文件、控制连接或产物访问。`newPage`、清 Cookie、关闭页面也不能代替完整任务边界。`storageState` 可携带 Cookie、localStorage 和 IndexedDB 登录状态，而 sessionStorage 需要另行处理，审计时不能把“没有导入 storageState”当成所有状态都不会迁移。[BrowserContext API](https://playwright.dev/docs/api/class-browsercontext)、[Browser API](https://playwright.dev/docs/api/class-browser)、[认证状态](https://playwright.dev/docs/auth)

## 池化与跨任务检查

先从材料选择有据分支，不按表逐项发包。动态对照优先用两个自有测试身份 A/B 及无敏感随机标记；只有单身份时，也可按可靠归属和明确不应共享的两个任务做对照，不因账号数量否定已有证据。

| 边界与可证伪假设 | 最小对照与应保留的观察 | 需要排除的正常解释 |
|---|---|---|
| 租户到 context/profile 的分配遗漏，B 继承 A 的状态 | A 在自有同源夹具中写唯一的服务端/HttpOnly Cookie、脚本 Cookie、local/session storage 和 IndexedDB 标记；结束后 B 的独立任务访问同一夹具，关联分配记录与实际读到的标记。分别核新 context、持久 profile、显式 storageState 注入和对象池归还路径 | 同账号有意续用登录；两任务明确共用工作空间；应用主动复制了允许共享的数据；A/B 实际使用同一会话 |
| HTTP cache、Cache Storage 或 Service Worker 跨任务保留私有响应/拦截行为 | 用自有同源资源记录服务端请求与每次不同的返回；A 注册只返回 A 标记的 Service Worker/Cache 条目，B 再请求并同时核服务端访问日志、响应来源和页面结果 | 公共缓存内容一致；夹具自身返回旧标记；请求本来由 Service Worker 处理；只看路由/代理未见请求便误判“没有加载” |
| 权限、仿真和注入脚本沿用 A 的授权 | A 只对自有 origin 设置一个可无害观察的权限/地理位置/headers/init script，B 在独立任务查询默认结果；关联 context 创建参数与 `clearPermissions`/销毁路径 | 浏览器默认策略改变；站点自身保存选择；B 的任务模板本就声明相同权限。权限支持会随浏览器及版本变化，必须按实际构建解释 |
| 下载、临时目录或 profile 文件越过任务归属 | A/B 各生成无敏感小文件，核规范化后的真实目录、文件句柄、权限、清理和再次分配；关闭 context 后另由独立检查者确认临时下载不存在，显式保存的业务产物仍按归属可取 | 共用目录但名称、句柄和访问控制正确；文件被业务显式 `saveAs`/搬运为产物；只有文件名碰撞而无内容错配 |
| screenshot/PDF/HAR/video/trace 或日志映射越过任务归属 | A/B 各产生带不同标记的对象，分别对列举、读取、下载、删除/分享做 A 允许、B 拒绝；核对象 key、数据库 owner、签名 URL 与日志查询条件 | 对象按产品设定公开；测试身份具有管理员权限；trace/HAR 中出现 A 的页面内容但对象只对 A 可见，这属于内容敏感性而非跨租户读取 |
| 复用 browser 进程时 context 已换但 browser 级资源未换 | 记录 browser PID 与启动时间、context/profile ID、browser 级 CDP 会话、代理与下载策略；在同进程连续 A/B 任务中核 browser 级设置是否被重置或禁止下放 | PID 不同并不自动证明干净；PID 相同也不自动证明状态共享；框架在 browser 级有意固定的只读配置 |
| 取消/超时后迟到结果写回已复用槽位 | 在隔离夹具中让 A 的正常任务延迟后取消，再按正常流程分配 B；关联 job、attempt、worker 代际与产物提交的条件，核 A 的回调是否仍能提交给 B | HTTP 超时但后台任务按约定继续；取消仅停止等待；旧产物明确属于 A 且 B 无权取得 |
| 重试、崩溃恢复或租约过期混用身份/结果 | 使用自有可恢复任务，按实际恢复机制观察重试是否保留租户、原 job 与新 attempt；核幂等键、恢复快照及旧连接失效 | 合法同任务重试复用产物；日志重复但没有重复提交；未证实终态便重发造成测试污染 |

下载对象通常随 Playwright context 关闭而删除，但 `launchServer` 的显式 `artifactsDir` 不会仅因 browser 关闭而自动清理；实现还可能把下载搬到业务存储。必须核实际路径和搬运代码，不能从框架默认值推断目标残留。[Download API](https://playwright.dev/docs/api/class-download)、[BrowserType API](https://playwright.dev/docs/api/class-browsertype)

Service Worker 能代理页面请求，某些页面级网络观察会因此缺失；用服务端夹具日志、`response.fromServiceWorker()` 或 context 级事件区分缓存命中、Service Worker 响应和真正的网络请求。[Playwright Service Workers](https://playwright.dev/docs/service-workers)

### A/B 任务对照

在离线夹具或明确授权的测试环境按下列顺序执行；实际调度不能确认复用同一槽位时，阴性结果只覆盖“本次分配”，不能证明复用路径安全。

1. 为 A、B 建两个无共享权限的测试身份，生成不可预测且不含秘密的 `tenant/job/attempt/marker`。记录实际 worker 槽位与代际、browser PID/启动时间、context/profile 和任务终态。
2. A 访问自有同源夹具，把不同 marker 分别放入 Cookie、local/session storage、IndexedDB、HTTP/Cache Storage 和 Service Worker 响应；设置一个无害权限覆盖，生成小下载、产物、trace 与日志。每项使用不同 marker，避免把一条残留误归到另一条通道。
3. 让 A 按正常完成路径释放，先保存清理开始/完成和对象归属证据。清理函数返回成功只是待核事件，不是“状态已不存在”的证据。
4. 让 B 经正常调度取得下一任务；核分配记录后访问同一夹具，并对 B 自己的状态做正对照。B 应看不到 A 的浏览状态，也不能列举、读取、删除或分享 A 的产物与日志。
5. 由不调用被测清理函数的独立检查路径验证：旧 context/target/控制连接不可再用；旧 profile/临时目录已删除或槽位被隔离；进程没有持有旧文件；B 的新目录不解析到 A 的路径。检查者可以是测试进程中的只读文件/进程观察器或服务端对象存储查询，但其身份与来源必须记录。
6. 在可恢复离线夹具中分别重跑 timeout、cancel、lease expiry、worker/browser 异常退出；每次从干净夹具开始，不把上一轮残留当成下一轮结果。生产服务不做故障注入，除非授权明确包含该动作。

共享缓存、context、profile、控制连接和文件系统是不同分支；一个分支正常不能代表另一个已测。发生任一自有 marker 越界即保存最小证据并停止扩大，不读取其他租户数据。

### 生命周期与租约检查

| 事件 | 必须保持的不变量 | 夹具中的区分观察 |
|---|---|---|
| 正常完成 | context/页面关闭，控制能力撤销，产物以创建时的 owner 落账，清理后才把槽位标为空闲 | 对照“完成响应时间、清理完成时间、槽位再次分配时间”，不能只看 HTTP 200 |
| 客户端断开或超时 | 服务端按声明语义继续或取消，但终态唯一；旧客户端不能在 B 接管槽位后提交或恢复成当前会话 | 保存后端 job 状态和旧连接关闭原因；客户端超时不等于 worker 已停止 |
| 主动取消 | 取消令牌传播到页面、下载、trace 与产物提交；迟到回调按原 job/attempt 拒绝 | A 延迟回调在 B 分配后到达，观察提交被拒及 B 对象不变；不反复放大竞态窗口 |
| lease 过期/重试 | 新 attempt 获得新代际；旧 lease 不能 heartbeat、提交终态或写入新 attempt 的对象 | 同一 job 的两个 attempt 分开记录，核幂等键和 compare-and-set/代际校验 |
| worker/browser 崩溃 | 受影响槽位进入清理或隔离，旧 PID/连接/句柄失效；恢复任务不继承未知 profile | 只在一次性夹具终止自有进程，核监督器、孤儿进程、目录和任务恢复；崩溃本身不是安全效果 |
| 清理失败 | 不发布“可复用”；重试有上限和告警，人工恢复不会把旧对象改绑给新租户 | 人工制造一个无敏感、可恢复的删除失败，观察槽位被 quarantine；无此夹具时转源码审计 |

## 控制服务的四层权限

分别核“能连上入口”“能建立/恢复会话”“能操作哪个 target/context”“能使用哪些能力”。保存代理、网关和服务端各自的身份绑定；入口鉴权通过不代表已有租户级授权，WebSocket upgrade 成功也不证明拥有目标。

控制调用身份、浏览器 OS 进程身份、页面中的网站登录身份和网络代理身份是四个不同主体。页面 Cookie 只说明该页面可能以某网站用户访问；它不认证谁可发 CDP/WebDriver 命令。反过来，获得 browser/page 级控制通常足以观察或改变该页面，因此控制服务的凭据、会话 URL 和调试链接按控制能力保护，不能当普通页面 URL 记录。

### 对象级授权矩阵

配置审计先沿每个动作找到入口中间件和对象 owner 查询；动态验证仅交换 A/B 自己创建的对象 ID，不枚举未知 ID。

| 动作 | A 的正对照 | B/失效身份的拒绝对照 | 必须关联的服务端证据 |
|---|---|---|---|
| 连接与 WebSocket upgrade | 有效 A 身份可连接声明入口 | 无身份、错误受众/过期身份被拒；HTTP 与 WS 路由策略一致 | 网关身份、上游身份传递、token 来源与脱敏、upgrade/close 结果 |
| 创建会话 | A 创建的 session 绑定 A tenant/job 和服务端生成的对象 ID | B 不能借 A 的创建参数把 owner 指向自己，也不能替 A 创建高权限会话 | create 路由、owner 写入、允许的 browser/capabilities/launch options |
| 枚举与状态 | A 仅看见 A 的已知会话及必要字段 | B 的列表不出现 A；未授权管理/GraphQL/status 路由不可达 | 查询过滤条件、总数/字段脱敏、Router 与内部组件暴露面 |
| 附着、恢复与命令 | A 可附着自己的 session/target 并执行无害页面动作 | B 使用已知的 A ID/重连 URL 仍被对象授权拒绝；关闭后 A 也不能恢复 | session→tenant/job 绑定、每次 attach/reconnect 校验、旧连接撤销 |
| 关闭、取消与 kill | A 可幂等关闭自己的对象 | B 不能关闭 A；会话已换代时旧 owner/lease 不能关闭新对象 | close/kill 路由、代际条件、终态、清理与审计事件 |
| 下载、截图、PDF、HAR/video/trace 与日志 | A 可列举和读取自己的对象 | B 对 A 对象的列举、读取、签名、删除和分享均拒绝 | artifact owner、对象 key、签名 URL 受众/有效期、日志租户过滤 |
| proxy、headers、文件、扩展、启动参数和网络暴露 | A 只能选择业务允许的受限能力 | 普通身份不能把请求升级成管理/宿主文件/任意启动能力 | 从外部字段到实际 API/参数的消费点、白名单、代理凭据保存与脱敏 |

若所有租户本来共享同一个上游服务 token，该 token 只能证明“调用者可进这个服务”，不能替代应用的 tenant→session/artifact 授权。对象 ID 随机也不是授权；反向代理隐藏管理 UI 也不证明 WebSocket、GraphQL 或内部组件同时受保护。

| 对象 | 审查重点 | 能改变判断的受控对照 |
|---|---|---|
| Browserless | 核实际版本/发行模式及所有 REST、BQL/CDP/Playwright、`/sessions`、live/reconnect 和管理/GraphQL 路由。自托管 `TOKEN` 未配置时端点可无认证；`KEY` 是许可证，不是 API 身份。`/sessions` 可列运行会话，live URL 可作为 bearer 能力，故业务网关仍须把 token/URL 绑定到 tenant、session 和产物 | 使用自己的有效/无效测试身份及 A/B 已知会话，逐项核列表、attach/reconnect、kill、download/trace 的允许与拒绝；不猜 token、构造未知 session 或把链接写入日志/工单 |
| Selenium Grid | 区分对外 Router/Standalone 与 Node、Session Map、Distributor、Queue、UI/GraphQL 等内部面。Router 的 username/password 与 Node registration secret 保护的对象不同；核网关身份是否持续绑定 WebDriver session，BiDi/CDP WebSocket 路径是否经过同一授权 | A/B 各建一个已知自有 session，仅比较 create/status/command/delete 与 WS 的正常动作和跨归属拒绝；只返回 session ID、Grid status 或节点信息不自动证明可操作浏览器 |
| CDP | 核 `/json/version`、target 列表及 browser/page WebSocket 的实际暴露与代理。browser target 具备列举、创建、附着、关闭 target/context 以及 browser 级权限/下载设置等能力，不能与单页面调试混用；Chrome 136 对默认用户目录的远程调试限制也不提供多租户鉴权 | 在隔离服务中仅对 A/B 自建 browser context 和测试页面核列表过滤、attach、命令与关闭；目标可见、WS 可连接和页面结果分别记录，不升级为 OS 执行 |
| Playwright 服务 | 核 `launchServer`/连接代理的实际暴露、认证与 context 生命周期；有 `exposeNetwork` 时确认其暴露的是连接客户端的网络，避免把该网络观察归到服务端 | 对照两个自有调用身份的 context/产物；记录浏览器与连接客户端归属，不自动开启网络暴露或改变启动配置 |

具体认证选项随版本和部署方式变化，应以目标二进制自带帮助及当前官方资料核对：

- Browserless 官方配置区分 `KEY` 与 `TOKEN`，并说明未设置 `TOKEN` 时端点无认证；连接 URL、会话列举、持久会话和 live URL 又是不同入口。[Docker 配置](https://docs.browserless.io/enterprise/docker/config)、[连接端点](https://docs.browserless.io/overview/connection-urls)、[`/sessions` API](https://docs.browserless.io/enterprise/utility-functions/sessions)、[标准会话](https://docs.browserless.io/baas/session-management/standard-sessions)、[live URL](https://docs.browserless.io/bap/session-management/live-url)
- Selenium Grid 的 Router 面向客户端并路由 session；GraphQL 和 Grid endpoints 可显示 session、node 或队列信息。CLI 的 Router username/password、TLS 与 registration secret 语义不同，文档也提示应以当前 jar 的 `info security`/`info config` 为准。[Grid 架构](https://www.selenium.dev/documentation/grid/getting_started/)、[CLI options](https://www.selenium.dev/documentation/grid/configuration/cli_options/)、[Grid endpoints](https://www.selenium.dev/documentation/grid/advanced_features/endpoints/)、[GraphQL](https://www.selenium.dev/documentation/grid/advanced_features/graphql_support/)
- CDP 官方协议暴露 browser endpoint 和 target 操作；Chrome 对远程调试默认 profile 的限制旨在保护真实浏览资料，不能替代入口和对象授权。[CDP endpoints](https://chromedevtools.github.io/devtools-protocol/)、[Target domain](https://chromedevtools.github.io/devtools-protocol/tot/Target/)、[Browser domain](https://chromedevtools.github.io/devtools-protocol/tot/Browser/)、[Chrome 远程调试变更](https://developer.chrome.com/blog/remote-debugging-port)

这些产品提供远程浏览器控制是正常功能，只有实际偏离身份、对象或能力边界才进入漏洞结论。Browserless 的 `/download`/函数类接口、代理选项和 Selenium capabilities 都可能是产品设计能力；先核业务是否有意授予，再审白名单、凭据处理、产物归属和审计，而不是因接口能力强直接报漏洞。[Browserless REST APIs](https://docs.browserless.io/rest-apis/intro)、[Browserless proxies](https://docs.browserless.io/rest-apis/proxies)

对于 URL、headers、proxy、storageState、下载目录、扩展和启动参数等可配置能力，先追到服务端实际消费与白名单，再判断调用者是否能越出其业务权限；字段出现或框架 API 支持不能证明目标接受。无需尝试外部扫描、爆破、未知会话或真实文件读取来补证据。

## 收口与修复映射

每次对照至少保留：服务/镜像版本与配置来源、调用身份和预期租户、job/attempt/lease 与 worker 代际、browser/context/session/target 的自有 ID、操作与时间、HTTP/WS 结果、产物/日志对象 ID、独立清理观察及原始证据引用。token、Cookie、WebSocket URL、代理凭据和页面内容只存于受控原始证据，不抄入普通日志或分析摘要；若它们是正式复现请求不可缺少的部分，按本项目报告规则在受控原件中保留完整请求，不在一般结论中扩散。

停止条件按边界而不是按请求次数定义：

- 任一 A marker 被 B 读取、B 能控制/关闭 A 的自有会话，或 B 能取得 A 的产物/日志时，保存一次最小正例和正常对照即停止扩大；关闭测试会话并撤销临时链接。
- 只证明端口、状态页、WS upgrade 或对象 ID 可见时，结论停在相应入口观察；没有对象操作或受保护效果，不写“会话接管”。
- 相同身份、相同前提和相同拒绝重复出现时停止重试；下一步必须能改变版本、路由、owner 绑定或观测点。
- 清理结果未知或失败时停止把槽位分给 B，在夹具中标记 quarantine；生产环境没有故障注入授权时转源码/配置证据。
- 发现未知真实会话或数据时不打开、不附着、不关闭，记录最小元数据后按既有报告渠道处理。

复用主技能的 case 与状态字段，记录具体不变量、身份/任务/对象归属、正常对照、实际效果和来源。隔离夹具只证明该实现与配置的结果；线上端口开放、源码疑点和自有复现分别陈述。无边界效果时保留观察或 candidate，不能因“复现了连通/延迟/崩溃”标 reproduced。

修复建议对应已确认的根因：按业务边界创建并释放 context/profile；为文件与产物保存可靠归属和读取授权；提交结果时校验 job、attempt 与租约代际；撤销旧控制连接与会话能力。修复验证复用同一组自有标记与允许/拒绝对照，同时检查合法任务仍能完成。不要将“每任务新 context”当作所有隔离问题的通用修复。
