> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 知识库索引

实战方法论 / 测试清单 / 场景矩阵。与 `SKILL.md` 流程配合使用。

## 使用约定

- 先理解当前功能与证据缺口，再按需查专题；需要从业务现象找方法时用 `打穿短表.md` 定位。已有明确问题可直接进入模块，长篇先定位相关章节，不要求每站通读整库
- 磁盘有 `*src经验.md` 才开专篇，没有不算缺。开 `SKILL.md` 不会再带集团日记
- 短表和漏洞类型矩阵用于补漏。按具体业务、输入与消费者选择适用假设和观测通道；没有条数差分、回显或第二账号不排除整个类型。身份/签名/工具条件不足保留相应分支，正常/等价证据和实际结果决定已测范围。
- 方便和能力优先；省 token 是顺带，不挡开模块
- 短表点名的手法用标题搜。有指针的肥篇只留实战中文 + 指针段；禁开/几乎不交的篇已收成一行。手法行不删、算成不改矮。
- 篇内跳转已改成本目录真实文件（`idor-test.md` 一类）；不要再跟 `../xxx/SKILL.md`
- 与 `rules` 冲突时 **以 rules 为准**（挖什么 `src-value`；CORS 不挖 `cors-vuln-report-priority`；写不写 `vuln-report-format`）
- `cors-test.md` 沿用当前 CORS 研究取舍。`llm-security-test.md` 用于 AI 工程安全分流，纯聊天越狱不作为 SRC 开场；`401-403-bypass.md` 不磨登录 HTML。
- 正式 SRC 报告：`rules/vuln-report-format.md`
- **发现状态不是事实判决**：`candidate/source-confirmed/reproduced` 只表示账本记录；正式成稿前必须通过账本 `triage_review`，`confirmed_boundary` 还要有独立复核记录（本项目 = 用户明确确认后的 `operator-review`）。旧 `confirmed` 状态先迁移，不直接当作可提交漏洞。Critical 数量不是配额。
- 专题正文里的 `confirmed/confirm` 只表示该局部行为（例如解析、外联、缓存或协议差异）已观察；除非同时证明受保护边界被突破和实际影响，否则只能写 signal/candidate，不能直接写成漏洞确认或提高等级。

## 文件清单

| 文件 | 说明 |
|------|------|
| [component-vulnerability-analysis](../../component-vulnerability-analysis/SKILL.md) | 组件漏洞专项技能：从功能定位实际依赖/插件/中间件/原生消费者，分析已知漏洞适用性、配置与集成根因，接回现有业务未知和case |
| [server-browser-security](../../server-browser-security/SKILL.md) | 服务端截图/PDF/预览浏览器：内核与原生组件、池/任务隔离、控制服务权限、补丁与崩溃证据、容器和云身份边界 |
| `打穿短表.md` | 挖洞手法索引（一行/指针；正文仍在各模块） |
| [收尾自查-必打面清单.md](收尾自查-必打面清单.md) | 交接、换目标或成稿前核对相关假设的证据、未决问题和恢复条件 |
| `剧本/` | **功能点纵切剧本**（详情/列表搜索/上传/支付下单/分享/回调/登录认证/导出/消息评论/绑定邀请/后台管理/验证发码/Agent对话/组件暴露/演示体验/模板表达式/缓存Host/静态部署/流程状态机 19 口）：短表+模块的招按功能点串链，带业务副作用四级（读/写·己/停/界）、适用条件、对照和证据；短表入口为轻量目录，历史细节按条件读取；规程认 `dig-scope` §4.2.4 |
| `401-403-bypass.md` | **禁开磨登录 HTML**（已收成一行）；业务 API 401 现场自己打 |
| `api-gateway-test.md` | API 网关 |
| `agent-tool-exec-test.md` | 对话口工具真执行（不是越狱、不是云 IDE RPC） |
| `rce-surface-matrix.md` | RCE 执行面总表：命令、模板、解析器、连接器、CI/CD、插件、云/K8s、Agent、异步二阶与 SSRF 链 |
| `rce-coverage-matrix.md` | RCE 覆盖矩阵：语言/协议/中间件/业务动作/CI/CD/云/K8s/客户端/供应链/二阶链与交卷字段 |
| `ascgo-decompile-guide.md` | **APK/DEX 反编译**：ascgo（ASC 的原生 Go 实现）命令行出 Java 源，`list`/`findrefs`/`getclass`/`dump` 抽密钥·接口·逻辑，比 jadx 快、默认只出 App 自己的包（配 `mobile-app-test.md`） |
| `assetx-recon-guide.md` | **获取资产**：assetx（X 自建资产测绘平台）AI 只读接口对接，选目标/扩面/找攻击点，与 fofa 互补（配 `capx-capture-guide.md` / `js-reverse-guide.md`） |
| `authbypass-test.md` | 身份/会话认证与特权功能：低权限调用、入口/阶段一致性、角色来源、邀请委派、撤权、高权任务及灰盒等价证据 |
| `cache-poisoning-test.md` | 缓存投毒/欺骗（原有+补充） |
| `capx-capture-guide.md` | 流量取证与业务动作关联：已有本项目流量优先使用已加载的 MCP 列表/详情工具；相应工具不可用时才补同项目 REST。实例与端点说明见 [capx 技能](../../capx/SKILL.md) |
| `clickjacking-test.md` | 缺头不写（已收成一行） |
| `component-nday-test.md` | **组件 nday**（指纹→CVE→无害验证）：WebLogic/fastjson/Tomcat/Nexus/Nacos/Actuator/Jenkins/国产 OA/ImageMagick/ThinkPHP… 已知洞总调度台，指纹一中就查、落地引专篇；配 `剧本/组件暴露口` |
| [feature-component-analysis.md](feature-component-analysis.md) | 从功能语义提出开源库/插件/服务与自研实现候选，核实际消费者、部署、配置及数据流；已知漏洞适用性与集成缺陷并行分析，候选不当事实 |
| `opensource-framework-nday-test.md` | **开源框架/系统 nday**（若依 RuoYi 全系 + JeecgBoot/xxl-job 等）：源码全公开→`checkout tag` 白盒定位固定路由/默认口令/`${}` mapper；Druid 未授权、genCode 源码泄露、Shiro anon、定时任务 RCE、`dataScope` SQLi、jimureport SSTI；与 `component-nday`（商业组件/中间件二进制黑盒）分工；配 `剧本/组件暴露口` |
| `cloud-ide-codex-rce-chain.md` | 云 IDE/Codex 系：弱口令→RPC RCE→集群/API Key 链（短表有指针） |
| `k8s-container-escape-test.md` | K8s/容器边界：已有暴露/部署材料、身份与权限、隔离配置；实际逃逸按明确授权计划和隔离 host canary 验证 |
| `cors-test.md` | **不挖勿开**（已收成一行） |
| `crlf-injection-test.md` | 几乎不交（已收成一行） |
| `csp-bypass-test.md` | 几乎不交（已收成一行）；XSS 走 `xss-test.md` |
| `csrf-test.md` | 专题知识（hack-skills 导入或融合） |
| `csv-formula-injection-test.md` | 几乎不交（已收成一行） |
| `dangling-markup-test.md` | 几乎不交（已收成一行） |
| `dependency-confusion-test.md` | 几乎不交（已收成一行） |
| `deserialization-test.md` | 专题知识（hack-skills 导入或融合） |
| `dns-rebinding-test.md` | 几乎不交（已收成一行）；SSRF 走 `ssrf-test.md` |
| `el-injection-test.md` | 专题知识（hack-skills 导入或融合） |
| `email-header-injection-test.md` | 几乎不交（已收成一行） |
| `file-upload-test.md` | 文件上传（STS/列桶/分享鉴权等指针） |
| `ghost-bits-cast-test.md` | Ghost Bits 原理+常用字+公式；逐字节两套表已砍 |
| `graphql-test.md` | GraphQL（原有+补充） |
| `hpp-test.md` | 几乎不交（已收成一行） |
| `http-host-header-test.md` | 专题知识（hack-skills 导入或融合） |
| `http-smuggling-test.md` | 请求走私（原有+补充） |
| `http2-attacks-test.md` | 几乎不交（已收成一行）；走私走 `http-smuggling-test.md` |
| `idor-test.md` | 越权（中文主线 + 短表指针） |
| `info-leak-test.md` | 信息泄露 |
| [sql-injection](../../sql-injection/SKILL.md) | SQL 注入专项：字符/数字/排序起手，AI 核业务 oracle、布尔恢复、错误/时间归因及最小证明 |
| `injection-test.md` | 命令注入、JDBC、eval 与 SSTI；不再使用旧 SQL 判断流程 |
| `insecure-scm-test.md` | 专题知识（hack-skills 导入或融合） |
| `jndi-injection-test.md` | 专题知识（hack-skills 导入或融合） |
| `js-reverse-guide.md` | JS 逆向 |
| `llm-security-test.md` | AI 工程组件、模板、工具执行、服务端请求与数据权限的分流；线索按真实版本、可达性和边界验证 |
| `logic-test.md` | 业务逻辑（支付/流程 + 商家促销绑定） |
| `mobile-app-test.md` | **移动 App / APK / 客户端**：§1.1 核心源码/Manifest/组件/Native 与 §2.1 HTTP 动态业务并行；SDK、Intent/PendingIntent、WebView 深链、客户端信任、存储与媒体解析。工具按分支预检，不把抓包/双账号设为所有审计的前置；小程序见独立篇 |
| `mini-program-test.md` | **小程序（微信/支付宝/抖音）**：wxapkg 解包抽接口回 Web 打；**云开发 CloudBase / 云函数未授权 / 云 DB 越权=小程序独有大面**；SDK/appSecret 引 `mobile-app-test.md` |
| `frida-hook-guide.md` | **动态 Hook 方法论**（Frida/objection 总纲）：需要运行时观测时检查设备/Frida，涉及抓包时才检查 capx；Java/native 参数、签名输入、pinning/反调试和脱壳。观测能力不代替普通调用者可利用性；pinning 走 `capx-capture-guide.md`、native 定位走 `mobile-app-test.md` §3.2 |
| `oauth-jwt-test.md` | OAuth/JWT/SAML/OIDC（原有+多源补充） |
| `open-redirect-test.md` | 专题知识（hack-skills 导入或融合） |
| `path-traversal-lfi-test.md` | 专题知识（hack-skills 导入或融合） |
| `prototype-pollution-test.md` | 专题知识（hack-skills 导入或融合） |
| `race-condition-test.md` | 竞态（原有+补充） |
| `recon-methodology.md` | 侦察方法论 |
| `ssrf-test.md` | SSRF 总流程：实际请求者、预期策略、越界影响；渲染器/GOPROXY/对象回源等分支 |
| `ssrf-surfaces.md` | SSRF 入口目录：非 URL、远端资源、身份/PKI/SAML、独立加载器/GIS、包代理、存储、AI 与异步 |
| `ssrf-validation.md` | SSRF 技巧：归因/解析/重定向、证书验证、SAML/WebFinger、独立 loader、GIS、registry realm、分页/poll、FTP 与回归 |
| `subdomain-takeover-test.md` | 专题知识（hack-skills 导入或融合） |
| `type-juggling-test.md` | 专题知识（hack-skills 导入或融合） |
| `waf-bypass.md` | WAF 绕过 |
| `websocket-test.md` | WebSocket（原有+补充） |
| `im-realtime-test.md` | **IM/实时通信语义**（SSE/客服/私信/群）：`from` 发件人伪造、`type=text→card` 消息类型滥用、`sid`/`pin` 会话遍历、SSE `EventSource` 去凭证直连、跨域名同后端；WS 协议层仍走 `websocket-test.md` |
| `mobile-voip-media-test.md` | **移动 VoIP/RTC/媒体解析与零点击面**：来电/Push/未接听前信令、WebRTC/codec/native parser、内存安全、状态机和好友传播边界；配 `mobile-app-test.md` §3.7 |
| `mobile-client-advanced-test.md` | **移动客户端高级功能攻击面**：BLE/Wi‑Fi/IoT、IPC、插件、Push、外部硬件、跨运行时 Bridge、文件恢复、认证迁移、支付、系统能力、iOS 扩展；§13 case/修复回归；§14 `app-static-audit.mjs` 用法、分组、状态和自动化边界 |
| `xslt-injection-test.md` | 几乎不交（已收成一行） |
| `xss-test.md` | XSS：上下文、真实浏览器执行、投递与origin、CSP/Trusted Types；桌面桥与RCE独立分流 |
| `xxe-test.md` | 专题知识（hack-skills 导入或融合） |

**统计口径**：知识文件数量以当前副本的本目录直属 `*.md` 为准，排除本 `README.md`；`剧本/` 单独计数，不再维护手写总数。源码与运行态须分别核对文件/哈希，目录数不能证明已同步或已覆盖。SRC 报告版式见 `rules/vuln-report-format.md`，本库不定级。

**方法论与自动化分开验收**：有章节不等于有目标专用 harness/PoC；App 索引脚本只生成候选，IPA/Mach-O、完整数据流、运行时验证与 Native fuzz 等边界见 `mobile-client-advanced-test.md` §14。
