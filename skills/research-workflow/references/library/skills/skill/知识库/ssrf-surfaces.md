> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# SSRF 业务入口目录：46 个消费者与触发链

用于发现“谁在什么时刻，把哪份不可信输入变成了服务端请求”。本目录补入口和漏测条件；证据分级、探针和收尾标准见 [ssrf-test.md](ssrf-test.md)。按实际功能选行，不要求每个产品具备全部功能。

**本目录是候选面，不是产品漏洞清单。** 正常图片代理、Webhook、数据连接器本就需要外联；成功访问自有接收端，只证明存在请求消费者。漏洞结论还需要明确：低信任主体控制了什么、越过哪项预期限制、获得何种未授权请求能力，以及消费者归属。DNS 查询可能来自解析器、安全检查或链接扫描；浏览器/PC 本地请求也不能直接写成服务端 SSRF。[OWASP SSRF 防护原则](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)

下表“对照与漏测点”是依据功能原理提出的审计假设，是否成立取决于实际代码、版本、配置和执行身份。官方资料支持功能语义，不证明对应实现存在漏洞。样例域 `https://fetch-a.test/case/<id>`、`https://fetch-b.test/case/<id>` 只用于说明，在隔离测试环境映射到自有接收端；`.test` 不是可直接使用的公网带外服务。所有SRC先按框架根 `rules/ssrf-proof-target.md` 主动查官网；有SSRF专用设施先用它，已记录自建DNSLog可作补充观察；无官方靶时须有依据确认未指定才用其它主验证目标，查证失败不默认内网/元数据。本目录不授权真实目标探测、读取云元数据凭据、内网服务利用、扫描或横向移动。

## 快速分流

发现图片、Office、PDF、MP4/HLS等消费者后，按 [资源场景矩阵](../../../rules/ssrf-resource-scenarios.md) 恢复真实载体、引用类型、消费者、触发与产物。后缀/MIME/有效字节与解析/解码分开，格式不兼容不等于没有网络能力；正常文件不保证其内部引用被加载。先兼容业务基线，再按官网专用完整地址取证，不附任意后缀；按框架根 `feature-deep-investigation.md` 深挖当前关键未知。

| 观察到的功能 | 优先读 |
| --- | --- |
| 图片、正文、分享、订阅、导入 | A、B |
| 开放平台、连接器、RPC、API 文档 | C |
| SSO、OAuth、JWT、第三方登录 | D；SAML 与证书验证另看 I，先辨清协议角色 |
| Git、依赖、制品、构建 | E |
| 对象存储、CDN、迁移、备份 | F |
| 运维面板、监控、告警、异常分析 | G |
| RAG、模型、Agent、工作流、批量任务 | H |
| PKI/SAML、独立文档加载器、地图/地理数据处理 | I |

## A. 内容、导入与协作（01—05）

| 具体功能 | 可控来源 | 真实消费者与触发时机 | 对照与漏测点 |
| --- | --- | --- | --- |
| 01 头像/商品图代理与裁剪 | 图片来源、资源 ID 对应记录、样式中的背景图 | 图片代理、缩略图 worker；首次展示或请求新尺寸时 | 原图与缩略图可能走不同取图器；已缓存尺寸不外联，不能据此排除首次抓取。先区分返回原链接与后端实际取图。 |
| 02 远程文件导入与 OCR | 附件数组、`source` 对象、导入清单中的文件来源 | 下载器随后交给 OCR/解析 worker；提交与处理可分阶段 | 对照本地上传和远程导入、单文件与批量行；“格式不支持”可能发生在下载之后。记录请求阶段，不能把解析失败等同于没有外联。 |
| 03 分享卡片/书签/聊天链接展开 | 正文中的链接、首跳响应中的图片/嵌入资源引用 | 抓标题服务、卡片图片服务；发消息、存书签、接收方展开时 | 页面、卡片图和嵌入服务可能是三个消费者；逐跳用独立标记归因。排除浏览器和反垃圾服务访问。 |
| 04 RSS/Atom/日历订阅同步 | 订阅地址、条目中的 enclosure/附件、分页或后续订阅引用 | 定时同步器、附件归档器；保存后刷新或下一轮拉取 | 首次只校验 feed，后续才下载附件；取消订阅后的已排队任务也应记录。仅有条目链接不代表实现会跟随。 |
| 05 富文本/Markdown/邮件模板资源内联 | 正文、模板变量、图片引用和资源基址 | 邮件内联器、归档器、服务端内容预览；发送测试邮件或归档时 | 编辑器预览成功与发送 worker 行为不同；用自有测试收件箱，不把用户邮件客户端加载图片算作 SSRF。 |

这些入口的共性是“业务字段变成后端资源定位符”，不局限于 `url=`；OWASP 明确以远程头像和自定义回调说明这类输入边界。每个业务仍需找到真正的请求代码或可归因证据。[OWASP 业务场景](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html#context)

## B. 渲染、媒体与文件内嵌引用（06—11）

| 具体功能 | 可控来源 | 真实消费者与触发时机 | 对照与漏测点 |
| --- | --- | --- | --- |
| 06 HTML→PDF/截图/海报 | HTML 内容、文档基址、模板中资源位置 | 无头浏览器或排版引擎；生成、打印、预览 worker 执行时 | 对照纯文本、单一自有图片和完整模板；顶层地址限制不一定覆盖子资源。先确认渲染发生在服务器还是本机。 |
| 07 CSS 主题与 Web 字体 | 主题 CSS、样式导入、`@font-face` 的资源来源 | CSS/字体加载器；实际用到样式或字形时 | 字体未被使用、已有本地字体、缓存或字体格式拒绝都可能导致无请求；用小型合法测试字体和确实使用该字体的固定文本。 |
| 08 SVG 栅格化/矢量导出 | SVG 的外部资源引用、样式、相对资源基址 | 服务端 SVG 转换器；缩略图生成或导出时 | SVG 作为 `<img>`、独立文档、服务端库输入的规则不同；区分网络加载与 XML 实体解析，后者关联 [xxe-test.md](xxe-test.md)。 |
| 09 HLS 拉流/截图/转码 | Master/Media Playlist 中的变体、分片、初始化段、密钥 URI | 媒体下载器/解复用器；解析清单后按需取资源 | 清单合法且选中对应变体才可能跟进；每类引用单独使用标记。测试加密媒体只用自建固定测试密钥，不接触任何业务密钥。 |
| 10 DASH 点播处理 | MPD 中 `BaseURL`、分片模板、初始化段引用 | DASH 客户端或转码 worker；选中 representation 并定位分片时 | 对照顶层 MPD 和分片消费者；层级基址、清单刷新、模板变量可能改变最终目的地。不是每种媒体 SDK 都支持全部引用。 |
| 11 Office/电子书预览中的外部关系 | 文件包内外部图片、链接资源、关系目标 | 文档转换器或内容索引器；预览/抽取阶段 | 关系标记只说明包外引用，不保证自动下载；以自建最小文件对照“嵌入资源/外部资源”，排除用户打开文件后产生的客户端请求。 |

技术依据：渲染器可以有独立 URL fetcher 和资源基址；字体存在按需选取及下载规则；SVG 的资源类型与处理模式影响是否取外部资源。[WeasyPrint 资源获取](https://doc.courtbouillon.org/weasyprint/stable/api_reference.html)、[CSS Fonts 字体来源](https://www.w3.org/TR/css-fonts-3/#src-desc)、[SVG 外部资源与处理](https://www.w3.org/TR/SVG2/linking.html)

媒体清单本身能引用其他资源，应分别识别清单与下游消费者；文档包外关系是否加载则由消费端决定。[HLS RFC 8216](https://www.rfc-editor.org/rfc/rfc8216.html)、[DASH-IF 时序与资源定位](https://dashif.org/Guidelines-TimingModel/)、[Open XML 外部关系](https://learn.microsoft.com/en-us/dotnet/api/documentformat.openxml.packaging.externalrelationship?view=openxml-3.0.1)

## C. 集成平台、API 与嵌套输入（12—17）

| 具体功能 | 可控来源 | 真实消费者与触发时机 | 对照与漏测点 |
| --- | --- | --- | --- |
| 12 业务 Webhook/交付回调 | 回调配置、订阅 ID 指向的记录、每事件覆盖项 | 通知 worker；验证、首次投递、失败重试时 | 配置测试与真实投递可能使用不同客户端；保存后的目标变更、重试是否重新读取配置要分开检查。正常投递本身不是漏洞。 |
| 13 SaaS/CRM/数据源连接器 | `endpoint`、地区、实例名、连接 ID；响应中的分页/附件/任务查询位置 | 连接测试器、分页器和异步 poller；建连、翻页、等待任务、下载附件时 | 深化响应头 Link、正文 next 和 SDK 支持的状态查询 URL；分别检查基址、执行者、凭据作用域及缓存。字段存在不保证自动跟进，详见验证手册 §13.7。 |
| 14 OpenAPI 导入/在线 API 调试 | 文档内远程 `$ref`、`servers`、链接对象中的 server | 文档解析器在导入时取引用；服务端 API 调试器在执行时发业务请求 | `$ref` 解析与 `servers` 调用是两条链，分别归因。仅把 server 写入生成代码、或由浏览器“Try it”请求，不算服务端消费。 |
| 15 WSDL/XSD 连接向导 | WSDL import/include、schemaLocation、服务 endpoint | SOAP 元数据加载器与测试连接器；导入描述或执行自有测试操作时 | 命名空间 URI 是标识符，不能看到 URI 就认定会下载；区分 schema 取回、服务调用与实体解析三个动作。 |
| 16 GraphQL/JSON-RPC/gRPC 嵌套导入 | input 对象、数组项、map、JSON 字符串内部的 source、资源 ID 对应配置 | resolver/RPC handler 交给导入或转换服务；字段实际被消费时 | HTTP 顶层没有 URL 不代表没有面；依 schema 和正常请求解包。批量项逐个标记，不能把协议名本身当作存在 SSRF 的证据。 |
| 17 网关转发与服务端自调用 | 路由 ID、上游别名、受信代理转发的 host/proto；被业务读取的头字段 | 网关 upstream 解析器、生成后再访问链接的 worker | 头字段仅改变回显、重定向或邮件链接时属于别的问题；必须定位服务端的二次请求。常规 Host 路由到既定虚拟主机不自动成立。 |

规范把远程引用与服务地址分开；根据实现确认每类字段的消费者，避免把任何 URI 都当作网络请求指令。[OpenAPI `$ref`](https://swagger.io/docs/specification/v3_0/using-ref/)、[OpenAPI 服务地址](https://swagger.io/docs/specification/v3_0/api-host-and-base-path/)、[WSDL 2.0 import/include 与组件模型](https://www.w3.org/TR/wsdl20/)

## D. 身份协议与密钥获取（18—23）

先记录本产品在该链中是 RP/OAuth 客户端、授权服务器、资源服务器还是 JWT 验证器。同名 URI 在不同角色上由不同进程消费，不混用规范路径规则。

| 具体功能 | 可控来源 | 真实消费者与触发时机 | 对照与漏测点 |
| --- | --- | --- | --- |
| 18 OIDC Provider Discovery | 用户/管理员可配置的 issuer、支持时的 WebFinger 标识符与发现结果、OP 元数据 | WebFinger client→OIDC discovery client→按需密钥获取；配置或登录时 | 标识符发现、issuer 文档、jwks_uri 与 token/userinfo 分段归因；未启用 WebFinger 不强测。authorization_endpoint 常交浏览器导航，不算后端抓取；详见验证手册 §13.5。 |
| 19 OAuth 授权服务器元数据 | issuer、AS 元数据文档及其中端点 | OAuth 客户端元数据加载器；配置与相应授权流程时 | RFC 8414 和 OIDC 的带路径 issuer 派生位置不同；先按协议生成基线。元数据中的文档链接不代表实现会自动拉取。 |
| 20 OAuth 受保护资源元数据 | 资源响应指示的元数据位置、资源元数据中的 `authorization_servers` | 支持该规范的 OAuth 客户端；访问资源、发现授权服务器时 | 资源发现与授权服务器发现是连续但独立的信任边界；校验 resource 身份关联。先确认产品支持 RFC 9728，不能默认所有客户端都会跟进。 |
| 21 JOSE 远端验签材料 | 被接受的 JWS/JWT header 中 `jku`、`x5u` | JWT/JWS 验证器；选密钥或验证证书链时 | jku 指 JWK Set、x5u 指证书材料；kid 本身不是下载地址。获取证书与验证器继续联网是两段链，后者另看 43；仅信预配置材料是有效结果。 |
| 22 JAR 的 Request Object 获取 | 授权请求中的 `request_uri`，或已登记的请求对象位置 | 支持 JWT-Secured Authorization Request 的授权服务器；处理授权请求时 | `request` 是内嵌对象，`request_uri` 才可能引发获取；PAR 返回的 URN 引用不应当作任意 HTTP 抓取入口。只用自有客户端和无凭据测试对象。 |
| 23 动态客户端注册后的材料更新 | 客户端注册元数据中的 `jwks_uri`、实现会处理的展示资源 URI | 授权服务器的客户端配置/密钥加载器；注册检查、后续验签或缓存刷新时 | `jwks_uri` 与内嵌 `jwks` 不同；`logo_uri`/`policy_uri` 的展示语义不意味着后端必须下载。观察延迟密钥加载，勿用真实用户令牌触发。 |

对应规范：[OIDC Discovery 1.0](https://openid.net/specs/openid-connect-discovery-1_0.html)、[OAuth AS Metadata RFC 8414](https://www.rfc-editor.org/rfc/rfc8414.html)、[Protected Resource Metadata RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html)。这些规范分别规定身份关联和发现语义，不能将一套 well-known 拼接规则通用化。

JOSE 远端字段的定义与 JWT 的 SSRF 注意事项分属规范和最佳实践；请求对象与动态注册另有规范。[JWS RFC 7515 §4.1](https://www.rfc-editor.org/rfc/rfc7515.html#section-4.1)、[JWT BCP RFC 8725 §3.10](https://www.rfc-editor.org/rfc/rfc8725.html#section-3.10)、[JAR RFC 9101](https://www.rfc-editor.org/rfc/rfc9101.html)、[PAR 请求引用 RFC 9126 §2.2](https://www.rfc-editor.org/rfc/rfc9126.html#section-2.2)、[动态客户端注册 RFC 7591](https://www.rfc-editor.org/rfc/rfc7591.html)

## E. 源码、包代理与构建（24—29）

| 具体功能 | 可控来源 | 真实消费者与触发时机 | 对照与漏测点 |
| --- | --- | --- | --- |
| 24 Git 项目导入/镜像同步 | 项目源、保存的 remote 配置、导入任务中的仓库记录 | Git 客户端、镜像同步 worker；探测仓库、clone、定时 fetch 时 | UI 连通性测试与真实 Git 客户端可能不同；自建只含文本的仓库即可，不执行仓库代码。域名校验通过仍需确认其限制是否覆盖最终消费者。 |
| 25 Git 子模块与 LFS 对象获取 | `.gitmodules` 子模块地址、LFS 配置/批处理响应的对象下载位置 | 子模块客户端、LFS 客户端；启用递归拉取或物化对象时 | 顶层仓库固定不代表子资源固定；分开确认相对子模块解析、LFS 支持、子资源是否真的拉取。未启用子模块时记录功能不适用。 |
| 26 Go 模块代理/文档生成 | 模块路径、`go-import` 元数据中的仓库/代理地址 | 模块解析器和后续 VCS/代理客户端；缓存未命中时 | 输入是模块标识也能影响发现；由代理模式和路径决定是否执行 HTML discovery。只观察自有模块元数据和空白测试模块，不借代理访问第三方资源。 |
| 27 私有包代理/依赖审计 | 仓库配置、lockfile 的 resolved 来源、包元数据中的 tarball 下载地址 | 包代理、依赖解析或审计 worker；取元数据后下载包时 | 锁定包名不代表下载地址固定；区分 registry 查询与 tarball 消费。只用无安装脚本的测试包，并关闭与本测试无关的安装执行。 |
| 28 OCI 制品复制/镜像分析 | registry 来源、认证 challenge 的 realm、支持时 descriptor 的 urls、blob 位置 | registry client→token client→manifest/blob 下载器；认证与制品获取时 | 认证发现与 blob 获取分开检查；realm 会不会被消费、发送何种合成身份由实际 SDK 决定。无需启动容器或使用生产凭据，见验证手册 §13.6。 |
| 29 远程构建上下文/工件下载 | 远程 Git/tar 上下文、命名上下文、构建声明中的远端输入 | 构建守护进程或远程 builder；解析输入、准备上下文时 | 发起 UI 所在机器未必是下载机器；使用只下载测试文本且不含执行步骤的最小作业。原本授权任意远端输入时还需证明额外边界被越过。 |

技术依据：Git 子模块保存独立仓库位置，Go 模块发现可能解析 `go-import`；这些都是二次来源，仍受实际客户端配置影响。[Git 子模块](https://git-scm.com/docs/git-submodule)、[Git LFS batch 协议](https://github.com/git-lfs/git-lfs/blob/main/docs/api/batch.md)、[Go 模块发现](https://go.dev/ref/mod#vcs-find)

锁文件可记录解析来源，OCI descriptor 可带可选下载 URI，远程上下文由构建环境下载；这些功能是否受到租户出站限制，是应用集成需要核实的边界。[npm lockfile](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json/)、[OCI descriptor](https://specs.opencontainers.org/image-spec/descriptor/)、[Docker 远程构建上下文](https://docs.docker.com/build/concepts/context/)

## F. 对象存储、分发与迁移（30—33）

| 具体功能 | 可控来源 | 真实消费者与触发时机 | 对照与漏测点 |
| --- | --- | --- | --- |
| 30 对象存储镜像回源 | 回源规则、来源基址、对象 key、明确允许透传的参数 | 对象存储回源组件；缺失对象首次读取时 | 缓存命中与缺失是不同分支；用两个独立的新测试 key，避免删除业务对象或制造并发竞态。分清存储厂商与业务后端消费者。 |
| 31 CDN 图片处理/按路径回源 | 租户源站配置、转换规则、动态路径映射 | CDN edge 或图片处理节点；缓存未命中、生成新变体时 | URL path 可能只映射到固定源站，也可能参与目标构造；看最终地址与所属租户。边缘请求不能自动归因为业务应用服务器。 |
| 32 云迁移/跨存储同步 | 源连接配置、自定义 endpoint、清单中的对象来源 | 数据迁移 worker；校验来源、枚举后复制时 | “列对象”与“下载对象”可能走不同 SDK；只用自有空测试桶/固定测试对象，区分区域路由与用户可控主机。 |
| 33 备份校验/恢复包与归档目标 | 备份仓库、恢复 manifest 的片段来源、交付连接 ID | 备份验证器、恢复下载器、归档 worker；计划执行或校验时 | 备份目标测试通过不代表恢复链已覆盖；只读取合成测试归档，采用不会覆盖业务状态的验证模式。固定连接 ID 还要检查配置读取权限。 |

回源是明确的正常服务能力，关键是调用者能否改变不属于其权限的来源或使消费端突破预期目的地约束。缺失对象与已缓存对象行为不同，验证时保留该分支信息。[OSS 镜像回源工作机制](https://www.alibabacloud.com/help/en/oss/user-guide/configuration-examples-of-mirroring-based-back-to-origin)

## G. 监控、告警与诊断（34—37）

| 具体功能 | 可控来源 | 真实消费者与触发时机 | 对照与漏测点 |
| --- | --- | --- | --- |
| 34 可用性探测/网站截图监控 | monitor 配置、检查对象 ID、HTTP 检查脚本的目的地字段 | 探测 worker；创建测试、周期任务、故障复检时 | 先确认产品设计允许的地址范围和租户边界；有意提供网络探测不自动是 SSRF。仅给自有固定响应服务配置一个检查。 |
| 35 监控服务发现与采集 | 服务发现 endpoint、发现响应里的 targets、受配置影响的目标标签 | discovery client 随后交给采集器；定期刷新后抓指标 | 发现服务与 metrics 目标是两段网络请求；仅能控制展示标签不等于能控制采集地址。配置编辑权是否本来含目标管理权需说明。 |
| 36 告警接收器/遥测出口测试 | 告警路由到的 receiver 配置、遥测 exporter endpoint、保存的接收器 ID | Alertmanager 类通知器或遥测 exporter；测试告警、聚合投递/重发时 | 区分业务 Webhook 与运维通知的独立权限、网络位置；只发合成事件。不能利用真实告警正文测试跨域敏感字段转发。 |
| 37 崩溃堆栈补全/Source Map/符号下载 | 错误事件中的脚本来源、source map 引用、项目符号服务器配置 | 服务端事件处理与符号化 worker；收到事件后异步补全时 | 有些部署只读上传制品，不主动下载；先核实下载功能。用合成堆栈与空测试制品，避免上传真实源码、用户路径或诊断包。 |

监控配置可以分别定义服务发现和采集目标，告警系统还有独立的 HTTP 接收器；审计需要追到对应 worker，不能把一个配置页视为单一消费者。[Prometheus 服务发现与采集配置](https://prometheus.io/docs/prometheus/latest/configuration/configuration/)、[Alertmanager 接收器配置](https://prometheus.io/docs/alerting/latest/configuration/)

## H. AI、工作流与二阶任务（38—42）

| 具体功能 | 可控来源 | 真实消费者与触发时机 | 对照与漏测点 |
| --- | --- | --- | --- |
| 38 RAG 网页知识库/站点导入 | 起始页、页面子链接、站点清单、连接器的分页引用 | crawler/document loader；建立知识库与增量索引时 | 起始页与递归子链接、重定向是不同校验点；测试限制为一个合成根页和一个子页，不能扩大成网站抓取。已入索引缓存不外联不等于无消费者。 |
| 39 Embedding/rerank/模型服务连接器 | 提供方配置的 endpoint/base URL、租户连接 ID、fallback 提供方 | 索引 worker、查询 worker、模型网关；连接测试、向量化、检索重排时 | 只输入短固定测试文本和虚构测试 key；比较测试连接与真实调用、主连接与显式启用的备用连接。发出正常模型请求本身不是漏洞。 |
| 40 远程工具/Agent 集成连接 | 工具服务地址、远端 schema 的引用、工具返回的可继续获取资源位置 | 远程工具客户端、schema loader、后续资源读取器；登记或调用工具时 | 声明资源 URI 不代表自动读取；记录哪一步是模型选择、哪一步是真实客户端执行。限制为返回固定文本的自建工具，不执行远端动作。 |
| 41 ETL/低代码工作流 HTTP 节点 | 节点配置、上一步输出、变量映射、凭连接 ID 取出的目的地 | workflow runner/ETL worker；运行、分支切换、失败重试时 | 表单固定 URL 可能被运行时变量覆盖；审核保存值与最终求值后的目的地。只用无副作用测试流程，设置有限次数并确认任务结束。 |
| 42 报表订阅/批量导出后交付 | 订阅记录、导出任务的附件来源、接收端配置、每行覆盖项 | 报表渲染器和交付 worker；定时生成后分发时 | 创建时只验数据、生成后才取图/发送；区分渲染资源拉取与交付请求。只用空白报表和自有接收端，记录撤销后已排队任务是否仍消费旧配置。 |

RAG loader 可以递归读取子页面，因此允许起始域的检查与整个请求链的约束不能混为一谈；模型和工作流行是需要在实际集成中验证的审计假设，不假定所有实现会抓取给出的 URI。[LangChain RecursiveUrlLoader 的行为与安全说明](https://reference.langchain.com/python/langchain-community/document_loaders/recursive_url_loader/RecursiveUrlLoader)

## I. PKI、联邦、独立加载器与地理数据（43—46）

| 具体功能 | 可控来源 | 真实消费者与触发时机 | 对照与漏测点 |
| --- | --- | --- | --- |
| 43 PKI 证书链构建与吊销信息获取 | 可提交的测试证书、TLS 对端证书中的 AIA/CRL/OCSP 相关位置；应用证书校验配置 | 证书验证器、OS 链引擎或独立吊销查询组件；构建缺失链、校验状态或缓存刷新时 | 不同于 21 的 x5u 下载；证书含 URI 不证明自动联网。记录链状态、策略、缓存、实际 fetcher，测试证书只能触达自有接收器，见验证手册 §13.1。 |
| 44 SAML 联邦元数据与 Artifact 后通道 | 远程 metadata 配置、已被信任的实体元数据及其端点 | metadata provider 的导入/按需获取/定时刷新；Artifact resolver 在对应绑定流程中回调 | 两类消费者分开，artifact 本身不是任意 URL；检查谁能影响配置/已采信元数据。普通 SSO 浏览器跳转不等于后通道请求，见 §13.2。 |
| 45 JSON-LD/XInclude/XSLT 独立文档加载 | JSON-LD 远程 @context、XInclude href、XSLT import/include/document 等引用 | 各自的 document loader/URI resolver；处理、编译样式表、转换或展开时 | 关闭 XML 实体不代表独立 loader 已关闭；本地 catalog/cache 可能直接满足引用。先确认功能启用，再比较合法文档与单一受控引用，见 §13.3。 |
| 46 GIS/地图服务及外部地理数据 | 远程 SLD、图标、地图级联配置、WPS 输入引用；产品支持的地理文件外部引用 | 地图渲染器、数据源适配器、空间处理 worker；加载能力文档、渲染或处理时 | 服务端取样式/图层与浏览器取瓦片分开；管理员配置与低权请求的权限不同，不把厂商功能默认认成漏洞。按产品版本核对，见 §13.4。 |

43 的证书字段语义见 [RFC 5280](https://www.rfc-editor.org/rfc/rfc5280.html)，实际是否联网由验证库/系统策略决定。44 的远程加载与后通道分别参考 [Shibboleth 元数据提供器](https://shibboleth.atlassian.net/wiki/spaces/IDP5/pages/3199506865)、[Artifact Resolution](https://shibboleth.atlassian.net/wiki/spaces/SP3/pages/2065334690/ArtifactResolutionService)。

45 的加载机制分别参考 [JSON-LD 文档与 context 获取](https://www.w3.org/TR/json-ld11-api/#remote-document-and-context-retrieval)、[XInclude](https://www.w3.org/TR/xinclude-11/)、[XSLT](https://www.w3.org/TR/xslt20/)。46 以 [GeoServer 2.28 URL Checks](https://docs-archive.geoserver.org/2.28.x/en/user/security/urlchecks.html) 为具体实现示例，不能据此推断其它版本或 GIS 产品的默认行为。

### 已有入口的机制深化

- 18：WebFinger 前置发现，验证手册 §13.5；不另计新入口。
- 27/28：仓库认证 realm 与后续仓库选择，验证手册 §13.6。
- 13/41/42：分页与异步状态查询，验证手册 §13.7；不与已有 next 引用重复计数。
- 非 HTTP 消费者：FTP 控制/数据连接，验证手册 §13.8；只有真实功能支持时进入。

以上 §13 均位于 [ssrf-validation.md](ssrf-validation.md)，不是本目录内编号。

## 从“字段清单”走到“消费者图”的技巧

1. **按动作找入口。** 从导入、预览、连接测试、同步、发测试通知、生成、归档、重试等正常功能入手。先用 UI/正常 API 建立合法请求，再定位 JSON 嵌套对象、数组项和保存记录；不凭参数词表生成批量探测。
2. **区分直接值与间接值。** `connectionId`、`assetId`、模块名、对象 key 都可能经过查表/拼接变成地址。记录可控性来自哪个权限、哪次写入，不能因为接口中没有完整 URL 就结案。
3. **记录完整消费链。** 示例为“保存连接 → 同步 worker 取首页 → 分页响应 → 附件下载器”。各段使用独立 case 标记，后续 URI 来自远端响应时同样注明其控制者。
4. **顶层与子资源分开。** 同一个渲染任务里的 HTML、CSS、字体、图片，或媒体任务里的清单、分片与初始化段，可能使用不同 SDK/代理/网络策略。只选择实际支持的资源做最小对照。
5. **观察状态分支。** 缓存命中/缺失、首次任务/重试、同步调用/异步 worker、保存前/保存后、配置有效/已撤销，每次只变一个条件。等待范围按产品的正常任务时限确定，任务未完成记“未决”，不靠重复提交补证。
6. **鉴别真实请求者。** 将自有接收端记录、任务 ID、应用日志或隔离环境抓包关联；UA、来源 IP、DNS 记录单独都不足以确定具体进程。标明是否经过供应商代理、浏览器预取或链接安全扫描。
7. **把请求能力与漏洞结论分开。** 先确认消费者，再以规则允许的受控端点或隔离环境证实策略边界是否被突破。固定示例标记足以追踪流向，不附带真实 Cookie、授权头、文档正文或云凭据。
8. **停止条件跟证据走。** 已证明对应边界问题就保存最小样本与修复建议；不能将缺少回显升级为内网探测，也不能把某条链无外联泛化为全部 SSRF 面无问题。

每个候选至少记录：`编号 → 功能入口 → 可控来源/身份 → 保存位置 → 真实消费者 → 触发时机 → 每跳最终目的地 → 预期限制 → 正反对照 → 证据级别 → 未决原因/停止条件`。功能不存在、消费者不可达、正常外联、策略阻断和边界缺陷应分别保留，避免把“没看到 URL 参数”写成全站 N/A。
