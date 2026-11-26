> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# SRC 漏洞挖掘 + 白盒 0day 审计技能

已有任务按 [核心循环][core-loop] 读取账本，复用已有 case。账本状态、线索判定、固证和独立复核按 `ledger-write.mjs` 支持的命令处理。范围、身份与覆盖口径见 `rules/framework-core.md` 和 `CLAUDE.md`。

黑盒 SRC 与白盒源码审计同时具备。先理解业务或代码意图，再找认知盲区。

## 开工时多出来的动作

- **组件、服务端浏览器、无回显 SSRF** 分别转 [component-vulnerability-analysis][component-analysis]、[server-browser-security][server-browser]、[ssrf-dnslog][dnslog]。版本和补丁可先用已有材料审，不以拿到执行权限为前置。资源格式认 [资源场景][resource-scenarios]。浏览、抓包、工具选择、任务目录和 assetx 认对应 rules。
- **只分析还是接着挖**：用户只要理解业务时，读 [website-analysis][website-analysis]，交付业务地图即结束，不写探测步骤。当前任务已经是授权挖洞时，地图是准备，验证继续按本技能和 rules。
- **跨功能证据**：整理已有材料时保留原 case 的证据和已确认影响。材料涉及多个功能时，按 [功能覆盖账本][feature-ledger] 保留各自的来源和结论。
- **对抗性思考默认开启**：进入授权研究的功能点，在正常流程和基线之后，检查已有权限、对象、状态、资格、入口、解析或消费者约束能否被当前控制能力绕开。只选择有来源依据、能被观察结果区分的假设；没有可检验约束时记录未知，不自动发请求。
- **写越权按受控对象验证。** 使用自有或明确授权的身份/资源核归属、允许能力与实际变更；能新增/改回不等于有权在真实他人资源上测试。先存原状态，核终态和恢复/销毁，异步副作用另查。单账号有可靠归属与权限证据也可调查，不因缺第二账号全局 blocked；写分支缺对象/恢复条件时继续独立静态或查询分析。
- **会话**：不退出、不吊销用户现有会话。自有且可恢复的测试身份才测 logout、刷新票和撤权后旧票失效。每个测试身份用稳定、非凭据的 `sessionId`；保存失败、超时或取消不自动重放。
- **CORS 不挖。** 勿开 `知识库/cors-test.md`。登录、重置、改绑仍测。
- **默认已是授权 SRC。** 禁止开场盘问授权书、公司名、身份证明。开通业务认 [业务开通与关闭记录][service-changes]，收尾列出待关闭项。
- **报告**：统一只用 [report][report] 技能及其 `template.docx` / `render_report.py` 直接生成干净 DOCX 到 `Desktop\SRC报告`（或用户指定路径）；不建 `草稿/`、`_drafts/` 或多平台格式子目录，不在报告目录堆 `.md` 交付清单。
- **模糊目标**落盘 `资产/种子队列.md`（用户词、业务名、SRC 范围域、全资子公司，禁止只有原词一条）。一种子闭环、不问「要不要继续」、深挖优先认 `dig-scope`。起手按条件读 `打穿短表.md`；磁盘有 `*src经验.md` 才开专篇。认到编程台或 Codex RPC 时打开 `知识库/cloud-ide-codex-rce-chain.md`。禁报假点不等于根域永封。打开是登录页认 `dig-scope` §4.1.1。
- **测绘**没有独立 fofa MCP。补面用 `cehui_search`；品牌或标题用对应引擎的原生语法。不把品牌词当 domain，不并发打满全部引擎。key 不写进对话。FOFA 语法备忘在 `知识库/recon-methodology.md` 文首，不是开场。
- **RCE 先开** `知识库/rce-surface-matrix.md`（分流表）。长尾再开 `知识库/rce-coverage-matrix.md`。不要两篇一起通读。
- **交接**：在 `feature-ledger-audit.mjs --summary` 的全任务首页查看 `lead_work` 和 `completion_summary.high_priority_unresolved`。`--task-root` 指向任务根目录。按 [阻断分支的续跑][blocked-resume] 记录仍缺的条件。

功能约束绕过的具体分流按 [功能约束绕过][alternate-paths] 执行。只在有依据的约束和可区分观察下安排分支；没有新信息时转到 [深挖复盘][deep-review] 或其它可执行的证据缺口。

---

## 对得上再开

本表按当前业务场景选择模块；文件清单见「知识库目录」，规则与专项链接的用途见文末。

进站按 `dig-scope` §4.0 初识业务，逐功能执行“理解→对抗性假设→对照/取证→修正”。假设不限于矩阵，也不凑数量；再按需打开短表、
知识库与 `知识库/剧本/` 补相关路径。磁盘有 `*src经验.md` 才并行打开，没有不算缺。

### 功能点与证据记录

首次遇到功能点时，可先读已有页面、源码或流量。调用者、对象、正常终态或约束尚不清楚时，在 `business_model.unknowns` 记下具体缺口。已知事实附来源。功能归属还未确定的材料先保留来源和候选映射。 [首次记录与更新](../../rules/business-feature-analysis.md#何时分析与更新)

新任务按 [功能覆盖账本][feature-ledger] 的结构建账本。对已有账本，在相应 feature 下补充 `baseline` 或 `observation` 记录并关联来源，有相同用途的 case 就复用。记录结果和证据引用属于材料整理。既有 case 的状态变更和复核使用写入器已提供的命令，`--help` 列出支持的字段和操作。

复核单个功能的现有记录时，按 [计划器的参数说明][deep-investigation] 提供账本路径、任务根和功能 ID，再读其 `queues`。`reconstruct` 表示请求前提待补，是计划器队列名。全任务交接使用上面的审计简报，结合 [覆盖复盘][coverage-review] 说明仍缺哪些证据。

进站打法认 `dig-scope` §4；力气先砸哪认 `src-value` §1.1；每类怎么打认 `src-value` §3。模块提供技术，
实际顺序与完成状态按业务模型、证据和 §4.2.4 判断，保留其安全级约束。

| 目标特征 | 优先测试模块 |
|---------|------------|
| 功能涉及解析、渲染、转换、导入、表达式、连接器或其它组件消费语义，尚未识别具体实现 | [功能与组件推理][component-reasoning]：从功能提出候选，核真实调用、版本/补丁、配置与数据流；同时研究上游已知缺陷与集成边界，不限表内组件或 CVE |
| 服务端截图、HTML/PDF、URL预览、爬虫、浏览器worker/池或远程控制服务 | [server-browser-security][server-browser]：实际内核/构建、跨任务状态、控制面权限、原生组件、浏览器/容器隔离与云身份逐层审查；普通网页JS、连通或崩溃不自动等于RCE |
| 有用户体系（注册/登录） | `知识库/idor-test.md`（对象权限）+ `知识库/authbypass-test.md`（身份与会话，§4.2.2） |
| 有管理后台、商家/运营角色、邀请委派、资格限制或高权后台任务 | [authbypass-test.md][privileged-functions]：从已有低权限身份、已知受限能力与等价证据验证；不以持有管理员账号为前置 |
| 有搜索/筛选/成员查询功能 | 按业务模型核对象/角色授权与敏感字段（`知识库/idor-test.md`、`知识库/authbypass-test.md`、`知识库/info-leak-test.md`）；SQL 消费者用 [sql-injection](../sql-injection/SKILL.md)，命令/模板消费者用 `知识库/injection-test.md` |
| 有身份二维码、核验链接、证书/邀请票等签发产物 | 追对象来源→签发权限/绑定→下游消费→时效/撤销，按 `rules/research-evidence.md` 分别举证；`知识库/logic-test.md` 与授权模块补技术 |
| 有文件上传 | `知识库/file-upload-test.md` |
| 上传后被服务端**自动**转码/转换/转 PDF/缩略图/加水印/提元数据/OCR（不用绕后缀，你的文件就是喂给转换器的输入） | `知识库/file-upload-test.md`「上传即被解析 / 转换 / 转码触发 RCE」（图→ImageMagick·exiftool、PDF→Ghostscript、视频→FFmpeg、文档→LibreOffice·Pandoc；无害 DNSlog/读一行）+ `知识库/component-nday-test.md` §2.5 |
| 有远程导入/渲染、Webhook、身份/证书元数据、文档加载器、GIS、连接器、包代理、对象回源、AI 或后台抓取 | `知识库/ssrf-test.md` 总流程 → `知识库/ssrf-surfaces.md` 入口 → `知识库/ssrf-validation.md` 归因/解析/异步；图片/Office/PDF/MP4/HLS按 [资源场景][resource-scenarios] 核载体、内部引用、消费者/触发/产物；非URL字段也追实际请求者，官方完整靶不擅改 |
| 有评论/留言/富文本 | `知识库/xss-test.md` |
| 有支付/优惠券/积分 | `知识库/logic-test.md` + `知识库/race-condition-test.md` |
| 有实名/KYC/企业认证/资格或风控闸 | `知识库/logic-test.md` §1.4：用自有未认证账号测服务端状态校验、只读预览和能力边界；无沙箱/自有账号记 blocked，不伪造真人身份或不可逆认证 |
| 要花钱开通/买会员/增值/充值/续费 | `知识库/logic-test.md` §1.5/§1.6：金额/订单状态与权益授予/使用分别立假设；按已有对象、沙箱与可观察证据选择先后。无支付环境时权益使用可独立测，下单/回调分支记录恢复条件 |
| 接口返回字段涉及敏感性、归属或公开/共享策略未知 | `知识库/info-leak-test.md`：先核当前身份应获的数据范围；字段数量与正常回包不证明泄露 |
| GraphQL 接口 | `知识库/graphql-test.md` |
| OAuth/JWT/SAML 认证 | `知识库/oauth-jwt-test.md` |
| 多应用/父域 cookie/自研 SSO 门户（`callBackUrl`/`ticket`） | `知识库/oauth-jwt-test.md`「自研 SSO 横跳」（父域 cookie 跨应用、ticket 重放沿链发现下线应用、联邦 JWT `aud` 通用）+ `知识库/剧本/登录认证口.md` 第 12 步 |
| WebSocket 实时通信 | `知识库/websocket-test.md` |
| 有客服/在线咨询/私信/群聊/SSE(`text/event-stream`)/RTC 实时通信 | 业务字段语义走 `知识库/im-realtime-test.md`（`from` 伪造、`type` 滥用、会话遍历、SSE）；**来电/推送唤醒/未接听前信令/音视频 codec/native parser/附件自动预览**另开 `知识库/mobile-voip-media-test.md`，做静态 Source→校验→native sink 与自有账号不接听时间线 |
| App 有 BLE/Wi‑Fi 配网/局域网控制/二维码或 NFC；IoT 家庭/设备分享；App-to-App/Binder/OpenAPI；插件/热更新；Push/锁屏后台动作；RN/Hermes/Unity；支付收据或 iOS Extension | `知识库/mobile-client-advanced-test.md`：按功能状态机审 Source→权限/签名/归属校验→Sink；优先自有 A/B 设备和沙箱，覆盖配网、设备分享、IPC、动态代码、外部导入、认证迁移、支付、系统能力和 iOS 扩展 |
| API 网关/微服务架构 | `知识库/api-gateway-test.md` §零：RPC operation×实际通道×身份/对象；原始 JS 与清单/结果离线对账，匿名分支追 URL/包装，BFF 拒绝不覆盖其它通道 |
| CDN/缓存服务 | `知识库/cache-poisoning-test.md` |
| SQL 查询输入、字符/数字/排序参数，或疑似布尔/报错/时间注入 | [sql-injection](../sql-injection/SKILL.md)：简单语法探针起手，AI 核业务 oracle 与真假恢复；工具仅给信号，不凭长度/延时标签确认 |
| AI/LLM 功能 | 工具调用与执行边界走 `知识库/agent-tool-exec-test.md`；沙箱内 root 先做只读边界矩阵，实际逃逸须有 `authorization_ref`/报备范围后才可尝试；工程组件、模板与请求链的分流见 `知识库/llm-security-test.md`。纯聊天越狱不作为当前 SRC 开场 |
| 身份口拦了、对话口仍接、工具列表有 bash/shell/code_interpreter | `知识库/agent-tool-exec-test.md`（不是越狱，别开 llm-security 当开场） |
| 云 IDE / Codex / AI 编程台 | `知识库/cloud-ide-codex-rce-chain.md`（登录/RPC 调用者、工作区归属与执行边界；自有沙箱 root 不单独证明 RCE 漏洞） |
| K8s/容器暴露面、已有容器执行或部署/权限材料 | `知识库/k8s-container-escape-test.md`：源码/配置与身份隔离可先审，不要求先拿 shell；实际跨宿主验证按明确授权范围、隔离实例及 host canary 计划 |
| 前后端分离架构 | `知识库/http-smuggling-test.md` |
| 返回 401/403 | 核实身份、真实请求上下文和拒绝层：登录页走 §4.1.1，认证口走 §4.2.2，已识别的业务功能按实际权限边界选择适用对照。有效预期权限拒绝是当前假设的负证据；缺会话/协议只阻断依赖分支，不机械改 path/METHOD/头或喷登录 HTML |
| 公网已见 Redis/rsync/FPM/AJP/YARN/2375/h2-console | `知识库/info-leak-test.md` §五（见了才打）+ 对应 `ssrf`/`jndi`/`path-traversal` |
| 有 CORS / 跨域接口 | **跳过**（不挖，**勿开** `cors-test.md`）；转注入/越权等 |
| 有状态变更写操作 | `知识库/csrf-test.md` |
| 有 WAF 拦截 | `知识库/waf-bypass.md` |
| REST 大面积返统一码(result 50 / S4B / 1001 / sign error / 需 sig)、或请求必带 sign/sig/_signature/x-sign 参 | `知识库/js-reverse-guide.md` 流程二**逆签名穿透**(或找免签旁路口)——**签名闸是入口不是终点，禁直接判 N/A；探针被签名闸弹回 ≠ 交卷** |
| 路径/下载/读文件 | `知识库/path-traversal-lfi-test.md` |
| XML / 文件解析 | `知识库/xxe-test.md` |
| 有命令/诊断/转换口（ping/nslookup/域名查询/格式转码/ffmpeg/备份打包） | `知识库/injection-test.md` §命令注入 / §eval（数据库高权→§数据库落地；回显位试 §SSTI）|
| 看到导入/恢复/迁移/预览/导出/渲染/连接测试/工作流/插件/构建/调度/云函数/容器/Agent/消息消费等执行语义 | 先开 `知识库/rce-surface-matrix.md` 做分流；对上的长尾再开 `知识库/rce-coverage-matrix.md`。两篇不要一起通读。禁止只搜 `cmd/exec` 后判死 |
| 后台「添加数据源/连接测试/数据同步」可控连接串或 endpoint | `知识库/ssrf-test.md`：先区分正常连接与目标/租户/身份越界；连回仅证明可达性，不自动等于 SSRF 或 RCE。驱动与解析器线索另读 `知识库/injection-test.md` 的数据源分支 |
| 组件指纹/版本暴露（WebLogic/Tomcat、Nexus/Nacos、actuator/druid/heapdump、国产 OA、fastjson/shiro/T3 特征） | `知识库/component-nday-test.md`（指纹→部署版本/配置→可控输入与消费者→边界验证；组件指纹建立候选，不单独证明可利用的 RCE 入口）|
| 工作流/调度/低代码/AI 编排平台，或 AI 智能客服/知识库/Agent 后台（Activiti/Flowable、n8n/Node-RED、Kettle/Pentaho、Airflow/DolphinScheduler、Langflow/Flowise/Dify） | `知识库/component-nday-test.md` §2.7（先追配置输入→执行消费者→执行身份/授权边界；配置可达或正常受限求值不等于 RCE。Langflow 等历史 CVE 须核目标版本、路径与实际执行证据）→ 落地 `知识库/injection-test.md`（eval·SSTI）/ `知识库/agent-tool-exec-test.md`（对话口工具执行）/ `知识库/llm-security-test.md`（AI RCE 面分流）|
| **开源系统**指纹（若依 RuoYi `/druid`·`/tool/gen`、JeecgBoot `jmreport/`、xxl-job `xxl-job-admin`、Shiro `rememberMe=deleteMe`、默认 `admin/admin123`） | `知识库/opensource-framework-nday-test.md`（源码全公开→`checkout tag` 白盒：Druid 未授权/genCode 源码泄露/定时任务 `invokeTarget` RCE/`dataScope` SQLi/jimureport SSTI；与 `component-nday` 商业组件分工）|
| Java 反序列化 / 中间件 | `知识库/deserialization-test.md` + `知识库/jndi-injection-test.md` + `知识库/component-nday-test.md`（指纹定 nday）|
| 目标是 Android/iOS 移动 App、APK/IPA（给了安装包、源码或下载链） | `知识库/mobile-app-test.md`：**源码/组件/Native 与动态业务按分支并行**，不以抓包或双账号为全局前置。APK 用 `bin/app/app-static-audit.mjs` 建候选索引（用法见 `知识库/mobile-client-advanced-test.md` §14），再追 Source→校验→Sink；HTTP 业务走 §2.1 真实操作/对象差分，IPC 用普通调用者，解析器用本地样本/测试。只有动态分支需要时才用 `bin/app/app-preflight.mjs`、`知识库/capx-capture-guide.md`；反编译见 `知识库/ascgo-decompile-guide.md`。IPA 不由 APK 索引器处理；PC 桌面走 `pc-client`，小程序走对应行 |
| 目标是 PC 桌面客户端/EXE/MSI/DMG/AppImage、Electron/CEF/WebView2、浏览器扩展/PWA 或本地 Agent | 独立触发 `.claude/skills/pc-client/SKILL.md`：按安装更新、localhost/IPC、协议唤起、WebView/插件、凭据、服务/提权、解析器和后端信任边界编排；只用自有样本/设备/账号和可回滚夹具 |
| 小程序开发者工具、模拟器或内置预览承载第三方项目/插件，出现宿主网络或调试服务线索 | 同时读取 [预览宿主边界][preview-host] 和 `pc-client`；分别核内容来源、网络实现、本机端点归属/权限、调试上下文及额外宿主能力，保留未核条件；不能只按小程序后端路线收口 |
| 目标是**微信/支付宝/抖音小程序**（PC 微信 `Applet` 包 / 代码含 `wx.cloud` 云开发） | `知识库/mini-program-test.md`（解包 wxapkg 抽后端接口回本站打为主线；**云开发 CloudBase / 云函数未授权 / 云 DB 越权=小程序独有大面**；SDK/appSecret 引 `mobile-app-test.md`；抓包引 `capx-capture-guide.md`）|
| 子域/资产接管线索 | `知识库/subdomain-takeover-test.md` |
| Host / 缓存 CDN | `知识库/http-host-header-test.md` + `知识库/cache-poisoning-test.md` |

### WAF 拦了再开

有依据的变体被拦时，先区分网关拒绝与业务校验；按真实输入/消费者需要再查 `知识库/waf-bypass.md`，没有新信息保留阻断，不凭拦截推出有洞或安全。  
**禁止**开场对每个 path 丢 `'` 当 WAF 检测。  
**WAF 拦截只说明该请求路径受限。** 结合合法基线、输入是否被实际消费和当前假设判断后续；有新证据时检查相关协议/校验差异，没有新证据则记录阻断条件并转其它可验证分支。拦截不是源站有漏洞的证据，不因“被拦”自动加分或无限升级尝试；不把一个被拦变体推广成全站安全。

### nuclei（辅助，不是主路径）

主路径认 `dig-scope` §4，**不是**扫漏洞。  
nuclei 只在需要已知 CVE / 暴露面（actuator、swagger、已知中间件）时当辅助；**禁止**把「全量模板扫一遍」当本站矩阵或进度。需要时自己收窄模板，不要当开场必跑。

JS 逆向细节 → `知识库/js-reverse-guide.md`。动态业务与静态 JS 发现按当前条件并行；能运行时补真实动作与请求，缺浏览器/登录只阻断动态分支。

原生/Kernel/Chromium 走 `rules/researcher-blackbox-whitebox.md` 专项路线，不套 Web 路由模板。

确认发现后按 [report][report] 的验证门判断是否成稿，**正式提交稿走 report 技能**。成稿材料和原始证据留当前任务 `报告/`；
最终 DOCX 默认落 `%USERPROFILE%\Desktop\SRC报告`，用户指定位置优先。

中危升链、换站认 `dig-scope` §4.3。进不进短表只认 `hunt-iter`。spawn 交付必须含迭代。禁止破坏性利用、真资损；用户现有不可恢复会话受保护，
独立可恢复测试身份的生命周期验证按前述会话规则。

---

## 知识库目录

本节用于查找技术资料；完整文件清单及剧本入口由 `知识库/README.md` 维护。

知识文件目录：`知识库/`（与本 SKILL 同级）。进站先按 `dig-scope` §4.0 理解业务并建假设，再读 `打穿短表.md` 轻量目录，按条件打开其历史案例节；
对得上才开对应模块。禁止每站通读本目录。完整清单见 `知识库/README.md`。

| 文件 | 内容 |
|------|------|
| `知识库/idor-test.md` | 越权 / BOLA / BFLA |
| [sql-injection](../sql-injection/SKILL.md) | SQL 注入的上下文、简单起手、布尔/报错/时间/排序确认与最小证明 |
| `知识库/injection-test.md` | 命令注入、JDBC、eval 与 SSTI；旧 SQL 正文已移除 |
| `知识库/feature-component-analysis.md` | 从功能推断开源组件与自研实现，确认消费者、部署及配置，再研究已知缺陷和集成边界 |
| `知识库/rce-surface-matrix.md` | RCE 分流表，先开这一篇：入口语义、解析器/连接器、异步二阶 |
| `知识库/rce-coverage-matrix.md` | RCE 长尾，分流表对上之后再开：语言/协议/中间件/云与权限证据字段 |
| `知识库/ssrf-test.md` | SSRF 总流程、请求者归因、越界判据和状态 |
| `知识库/ssrf-surfaces.md` | SSRF 业务入口：非 URL、子资源、身份/PKI/SAML、独立加载器/GIS、构建/存储、AI 与异步 |
| `知识库/ssrf-validation.md` | SSRF 技巧：DNS/HTTP 归因、解析/重定向/子资源、证书/发现/仓库认证、分页/poll/FTP 二次连接与回归 |
| `知识库/xss-test.md` | XSS |
| `知识库/file-upload-test.md` | 文件上传 |
| `知识库/logic-test.md` | 业务逻辑 |
| `知识库/info-leak-test.md` | 信息泄露 |
| `知识库/graphql-test.md` | GraphQL |
| `知识库/oauth-jwt-test.md` | JWT / OAuth / OIDC / SAML |
| `知识库/race-condition-test.md` | 竞态 |
| `知识库/http-smuggling-test.md` | 请求走私 |
| `知识库/cache-poisoning-test.md` | 缓存投毒/欺骗 |
| `知识库/llm-security-test.md` | AI 工程安全分流；工具执行、组件、模板、请求与数据权限分别接对应专题 |
| `知识库/agent-tool-exec-test.md` | 对话口工具真执行（不是越狱、不是云 IDE RPC） |
| `知识库/api-gateway-test.md` | API 网关 |
| `知识库/websocket-test.md` | WebSocket |
| `知识库/im-realtime-test.md` | IM/实时通信语义（SSE/`from` 伪造/`type` 滥用/会话遍历/跨域同后端）|
| `知识库/mobile-voip-media-test.md` | 移动 VoIP/RTC/来电零点击面：push/信令→JNI/native codec/parser→内存安全、状态机、账号/好友传播边界；配 `mobile-app-test.md` §3.7 |
| `知识库/opensource-framework-nday-test.md` | 开源框架/系统 nday（若依全系 + JeecgBoot/xxl-job；白盒 `checkout tag`）|
| `知识库/js-reverse-guide.md` | JS 逆向 |
| `知识库/ascgo-decompile-guide.md` | APK/DEX 反编译出 Java 源（`list`/`findrefs`/`getclass`/`dump`，配 `mobile-app-test.md`）|
| `知识库/mobile-app-test.md` | 移动 App 全线：核心源码/Manifest/组件/Native 与 HTTP 业务并行；WebView、Intent/PendingIntent、存储和客户端信任边界；各分支分别取证，不以工具 READY 或候选索引当完成 |
| `知识库/mobile-client-advanced-test.md` | BLE/Wi‑Fi 与 IoT 分享、Binder/OpenAPI、插件、Push、QR/NFC/USB、跨运行时 Bridge、文件恢复、认证迁移、支付、隐私与 iOS 扩展；§13 case/回归，§14 静态索引 CLI 与能力边界 |
| `知识库/mini-program-test.md` | 小程序业务材料与后端；开发者工具/模拟器/内置预览另读 [预览宿主边界][preview-host]，两条范围分别记录 |
| `知识库/frida-hook-guide.md` | 动态 Hook 方法论（Frida/objection：hook Java·native / 绕 root·pinning·反调试 / 主动调用当签名机 / 脱壳；配 `mobile-app-test.md`）|
| `知识库/waf-bypass.md` | WAF 绕过 |
| `知识库/打穿短表.md` | 手法索引（弹药库：形成 §4.0 假设后再查，不替你想该打什么）；写/补只认 `hunt-iter` |
| `知识库/cloud-ide-codex-rce-chain.md` | Codex 系编程台：默认口 → RPC → 凭证 |
| `知识库/k8s-container-escape-test.md` | K8s/容器暴露面 + 容器逃逸 + 集群横移 |
| `知识库/401-403-bypass.md` | **禁开磨登录 HTML**（已收成一行） |
| `知识库/authbypass-test.md` | 认证绕过 |
| `知识库/csrf-test.md` / `知识库/clickjacking-test.md` | CSRF 按写口测；点击劫持缺头不写 |
| `知识库/cors-test.md` | **不挖勿开** |
| `知识库/path-traversal-lfi-test.md` / `知识库/xxe-test.md` | 路径穿越 / XXE |
| `知识库/deserialization-test.md` / `知识库/jndi-injection-test.md` | 反序列化 / JNDI |
| `知识库/prototype-pollution-test.md` / `知识库/type-juggling-test.md` | 原型链污染 / 类型杂耍 |
| `知识库/csp-bypass-test.md` / `知识库/http-host-header-test.md` | CSP 几乎不交（走 xss）；Host 头走 `http-host-header-test.md` |
| `知识库/subdomain-takeover-test.md` / `知识库/dns-rebinding-test.md` | 子域接管照打；DNS 重绑定几乎不交（走 ssrf） |
| `知识库/recon-methodology.md` | 侦察方法论（文首有 FOFA 最短语法；节奏仍认 dig-scope） |

---

## 白盒

用户给出项目路径或源码时，按本机 `researcher-blackbox-whitebox` Phase 0～6。本技能不另抄一套。

黑盒 SRC 与白盒通用产品报告统一走 [report][report] 的对应验证门和 DOCX 模板；本项目输出路径与原始证据保留见 `rules/vuln-report-format.md`。

## 链接用途说明

- **[核心研究循环][core-loop]**：读取账本中的研究状态、未决问题和下一步，完成观察后回写原 case。

[core-loop]: ../../rules/framework-core.md#research-loop

- **[组件漏洞分析][component-analysis]**：定位框架、依赖、插件及实际处理组件，分析上游缺陷、配置误用和集成边界。

[component-analysis]: ../component-vulnerability-analysis/SKILL.md

- **[服务端浏览器安全][server-browser]**：审查截图、PDF 渲染、浏览器池与控制服务的隔离、权限及实际内核。

[server-browser]: ../server-browser-security/SKILL.md

- **[DNSLog 观察][dnslog]**：使用自建平台分配域名、生成跳转链并查询 DNS/HTTP 日志，辅助回连归因。

[dnslog]: ../ssrf-dnslog/SKILL.md

- **[文件与资源场景][resource-scenarios]**：核对图片、Office、PDF 和媒体的真实格式、内部引用、处理程序及最终产物。

[resource-scenarios]: ../../rules/ssrf-resource-scenarios.md

- **[浏览器操作规则][browser-rules]**：说明浏览器工具选择、项目与账号隔离、登录态保存、抓包及故障处理。

[browser-rules]: ../../rules/playwright-browser-mcp.md

- **[工具选择与组合][tool-selection]**：按需要取得的证据选择当前可用工具，并保持身份、输入和结果来源一致。

[tool-selection]: ../../rules/mcp-tool-selection.md

- **[已有任务目录复用][task-directory]**：定位并复用已确认的任务根，避免重复建目录或继承错误的旧路径。

[task-directory]: ../../rules/desktop-task-folder.md#已有任务目录优先复用

- **[资产情报接入][assetx]**：将 assetx 的资产详情、路径、参数、JS 和变化接入功能分析及验证。

[assetx]: ../../rules/assetx-intelligence-workflow.md

- **[网站业务分析][website-analysis]**：梳理整体业务、角色、功能、正常流程、关键约束以及资料缺口。

[website-analysis]: ../website-analysis/SKILL.md

- **[业务分析与对抗性思考][business-analysis]**：理解正常业务约束，从可控输入、身份和状态提出可证伪假设。

[business-analysis]: ../../rules/business-feature-analysis.md#adversarial-reasoning

- **[从功能推断组件][component-reasoning]**：根据输入、处理语义与产物提出实现候选，再核实实际调用和数据流。

[component-reasoning]: 知识库/feature-component-analysis.md

- **[研究选题与证据增量][research-selection]**：根据具体边界和已有证据选择下一项研究，识别重复动作及在线猜测条件。

[research-selection]: ../../rules/src-value-hunting.md#research-selection

- **[高价值功能持续深挖][deep-investigation]**：围绕请求、身份、对象、基线、边界和异步结果，逐轮解决关键未知。

[deep-investigation]: ../../rules/feature-deep-investigation.md
[coverage-review]: ../../rules/research-coverage-review.md

- **[功能约束绕过][alternate-paths]**：研究同一功能在前后端校验、步骤顺序、不同入口和处理阶段中的差异。

[alternate-paths]: ../../rules/feature-deep-investigation.md#alternate-paths

- **[高影响链评估][high-impact-chain]**：从泄露、序列化数据或高权限处理线索追踪后续影响，逐跳核实输入控制与执行边界。

[high-impact-chain]: ../../rules/high-impact-chain-review.md

- **[深挖复盘与新假设][deep-review]**：现有方法无新增证据时，复核前提并寻找解析、异步、跨功能或替代处理路径。

[deep-review]: ../../rules/src-value-hunting.md#deep-review

- **[研究证据判据][research-evidence]**：定义正常基线、有效对照、业务结果、漏洞确认、覆盖范围和报告状态的判断要求。

[research-evidence]: ../../rules/research-evidence.md

- **[框架核心规则][framework-core]**：集中说明研究推进、证据判断、任务隔离和操作恢复等共同要求。

[framework-core]: ../../rules/framework-core.md

- **[功能覆盖账本][feature-ledger]**：记录功能、来源、case、证据及状态，并检查静态发现映射和未完成分支。

[feature-ledger]: ../../rules/feature-surface-ledger.md

- **[受阻分支续跑][blocked-resume]**：记录具体阻断、恢复条件和下一步；条件满足后恢复对应功能或 case。

[blocked-resume]: ../../rules/feature-surface-ledger.md#阻断分支的续跑

- **[业务开通与关闭记录][service-changes]**：登记 AI 开通或变更的业务、费用、续费和恢复结果，交接待关闭事项。

[service-changes]: ../../rules/service-change-records.md

- **[API 工作流会话与结果][workflow-results]**：区分任务身份、工作流执行、业务成功及超时未知，避免混淆状态或重复提交。

[workflow-results]: ../../rules/research-evidence.md#api-工作流会话与结果

- **[漏洞报告][report]**：提供报告验证、查重、定级、写作、DOCX 模板与受理评审流程。

[report]: ../report/SKILL.md

- **[管理后台与特权功能][privileged-functions]**：从已有身份和权限依据研究角色、资格、委派及高权限任务的实际边界。

[privileged-functions]: 知识库/authbypass-test.md#管理后台与特权功能按权限边界选路线

- **[开发工具预览宿主][preview-host]**：同时识别小程序业务与桌面宿主边界，核对网络、调试服务及额外宿主能力。

[preview-host]: ../pc-client/references/preview-host-boundaries.md
