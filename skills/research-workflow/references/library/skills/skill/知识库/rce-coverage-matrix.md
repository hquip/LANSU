> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# RCE 覆盖矩阵（授权 SRC · 无害验证）

本篇是 RCE 的入口调度和交卷标准。它解决“没有 `cmd`/`exec` 参数就认为没有 RCE 面”的漏测问题。测试只针对在册目标，先证明输入到执行器的可达性，再判断权限和影响；不落地 WebShell，不反弹，不下载，不扫内网，不读取业务数据，不创建或修改集群资源。

信息泄露、序列化响应、配置/源码和高权限消费者线索先接 [高影响链评估](../../../rules/high-impact-chain-review.md)：优先补有据的执行链，分别确认输出格式、回流可控输入、加载/过滤和触发/执行主体。响应对象、依赖指纹或 DNS/HTTP 回连不独立证明 RCE；已确认泄露保留，后续每一跳另立 case。看见输出会被下一个功能消费时，用 `ledger-write.mjs set-feed` 记下 `provides` 和 `consumer`，不要只写在备注里。本篇是长尾；分流先看同目录 `rce-surface-matrix.md`。

## 1. 统一数据流

每个候选面都按下列链路登记，不能只记一个 URL 或一个关键词：

```
入口信号 → 输入位置/编码 → 归一化或异步转发 → 执行器/解析器 sink
→ 执行身份与租户边界 → 安全探针 → 证据与清理
```

入口信号包括页面动作、真实抓包、JS/源码调用、响应错误、组件指纹、端口服务和后台配置。输入位置要覆盖 query、path、header、cookie、JSON 深层字段、数组、multipart 的文件名/元数据、WebSocket 消息和消息队列正文。对 base64、URL 编码、压缩包、模板变量和二次存储字段单独记录解码或触发步骤。

按实际消费者、可区分性和副作用选择探针，不要求固定逐级执行；版本、算术、网络和身份是不同观察能力：

1. 版本、能力列表、固定算术结果（例如表达式计算出的 `54289`）；
2. 企业 SRC 指定的 OAST/DNS 地址，或自有唯一 canary 的一次 DNS/HTTP 回连；
3. 单次、短时延的时间差；
4. 只读一行运行身份/版本信息，且不包含业务数据。

探针命中后停止继续扩大该效果，保存请求、响应、时间线、回连记录和权限上下文。算术结果先证明求值，DNS/HTTP 先证明对应解析/请求，时间差须排除重试和负载等混杂；RCE 需证明非预期代码/命令执行及输入到实际执行者的因果关系。普通参数发生代码注入本身即可违反该输入的设计约束，不强求跨租户或宿主逃逸；正常产品脚本和自有沙箱执行则需另核授权/隔离边界。没有回显时，可在条件允许的分支使用带外、时间或等价静态证据，不以“页面没变化”判死。

每次受控变体使用独立标记与任务/产物关联，区分研究者客户端、反向代理、安全扫描器、目标应用和异步 worker 发出的请求。标记被日志扫描器访问、HTTP 请求由正常抓取器发出，均不能确认执行。异步轮询按任务正常生命周期和预算进行，可多次只读观察；一次未完成不作阴性，未知提交状态不重复触发写操作。

## 2. 必勾入口矩阵

| 类别 | 触发信号 | 重点追踪的 sink | 首选无害证明 | 复核边界 |
|---|---|---|---|---|
| 服务端浏览器 | 网页截图、HTML/PDF、URL预览、爬虫、浏览器worker/池或控制服务 | 实际内核/构建、跨任务状态、控制会话归属、原生组件与进程/容器隔离；云角色另审 | 既有部署/补丁材料、A/B任务标记、控制面允许/拒绝对照、隔离构建日志 | 读 [server-browser-security](../../server-browser-security/SKILL.md)；网页JS、控制端点连通、崩溃、容器执行与云控制面权限分别举证，不自动拼成宿主接管 |
| 命令/参数 | 诊断、网络测试、备份、转换、压缩、主机名/IP/文件名字段 | shell、参数解析器、PowerShell/批处理、外部进程 | 固定算术或短时延；有回显时仅运行身份 | Linux/Windows 分开；分隔符注入和参数注入分开记录 |
| 表达式/模板 | 公式、规则、筛选器 DSL、模板预览、报表字段 | EL/OGNL/SpEL/JEXL/MVEL、FreeMarker/Velocity/Thymeleaf、Jinja/Twig/ERB、JS/Python/Ruby eval | 算术结果；无回显时唯一 DNS canary | 区分“模板渲染”与“模板执行”；存储后二次渲染要单独跟踪 |
| 反序列化/动态类 | 二进制或编码对象、`$type`/类型标签、ViewState、remember-me、YAML/XML、JDBC 参数 | Java/PHP/Python/.NET/Node/Ruby 反序列化、类加载、脚本引擎 | 版本/错误类路径；仅在规则允许时用 DNS-only 对象 | 先确认格式和依赖版本；不生成或投递命令 gadget |
| 文件处理 | 上传后缩略、转码、预览、OCR、元数据、PDF/Office/字体/音视频解析 | ImageMagick、ExifTool、Ghostscript、FFmpeg、LibreOffice、Pandoc、LaTeX、OCR/native parser | 自有最小样本触发唯一 DNS/HTTP canary，或读取非敏感版本 | 上传链要跟到异步 worker、队列和回调；禁止读取业务文件 |
| 归档/导入 | ZIP/TAR/7z、备份恢复、镜像/包导入、插件包、主题/模板安装 | 解包器、符号链接/硬链接处理、脚本钩子、安装器 | 自有夹具中的唯一标记文件或失败日志；不写目标路径 | Zip Slip、链接和覆盖风险只在自有目录/测试租户复核 |
| 数据源/连接 | 添加数据源、连接测试、ETL、BI、JDBC/ODBC/LDAP URL | 驱动握手、连接器、查询模板、脚本化驱动 | 自有端点 DNS/TCP 命中只证明对应解析/连接；关联实际发起者 | 不连接业务内网；正常连接是功能基线，须证明目标/动作/身份越界才定性 SSRF；执行器另核 |
| 工作流/调度/CI | BPMN、任务编排、定时任务、构建、Runner、ETL、低代码节点 | shell/python/JS 节点、Groovy、表达式、构建步骤、worker 插件 | 自有项目/测试租户运行固定算术或 canary；只执行一次 | 分开记录匿名、普通用户、管理员、worker 身份和租户边界 |
| Agent/远程执行 | 工具列表、代码解释器、云 IDE、Notebook、终端、WebSocket/JSON-RPC | tool call、kernel、RPC method、文件/命令 API | 工具回包中的唯一标记、固定算术或只读运行身份 | “模型口头说执行”不算证据；需要工具名、回包或可复核结果 |
| SSRF→管理面 | 已知单一内网服务地址、回包/JS/错误泄露的服务 | Redis/FPM/JMX/RMI、消息队列、Solr/ES、Zabbix、Docker/K8s、ArgoCD | 先读版本/健康接口；只证明未授权或连接能力即停 | 禁网段/端口扫描；不得创建容器、Pod、任务或写文件 |
| 客户端/本地桥 | Electron/CEF 自定义协议、WebView bridge、Intent/IPC、插件/热更新 | Node integration、IPC handler、native bridge、动态加载器 | 自有测试构建中返回固定标记或无害本地信息 | 目标设备/账号自有；不以 `exported`、字符串命中或崩溃单独判 RCE |

## 3. 语言、协议和运行时补面

当指纹或错误指向下列栈时，将其作为相关分支线索，结合真实功能、可控输入和消费者判断适用性；不等待出现“命令参数”，也不由栈名直接投递探针：

| 栈/协议 | 要找的入口 | 无害取证 |
|---|---|---|
| Java | ObjectInputStream、XML/YAML、Hessian/Kryo/AMF、JMX/RMI、Dubbo/gRPC/Thrift、ScriptEngine | 类名/版本错误、依赖指纹、DNS-only 探针；不投递 gadget |
| .NET | ViewState、BinaryFormatter/LosFormatter、JSON.NET 类型处理、ObjectDataProvider、PowerShell/反射 | MAC/签名状态、版本与配置、算术或错误差分；不伪造持久 ViewState |
| Python | pickle/joblib、PyYAML、Jinja、Celery/RQ/任务 worker、Notebook/kernel | 受控算术或 canary；确认 worker 身份后停 |
| PHP | unserialize、PHAR/流包装器、Twig、动态回调、Composer 任务 | 版本/回显/唯一 canary；不上传 polyglot 或写入服务器 |
| Node.js | vm/vm2、模板、`node-serialize`/函数反序列化、子进程封装、NPM lifecycle | 先核求值器、暴露对象和外层隔离；授权固定结果与真实后端证据按所证层级记录，算术不代替 OS 执行 |
| Ruby | Marshal/YAML、ERB、动态 `send`/任务 worker | 算术或 DNS-only；区分安全加载器版本 |
| Go/原生组件 | `text/template`、插件/脚本、cgo/native 解析器、CGO 外部进程 | 版本、错误栈、测试样本回调；崩溃只记内存安全候选，不写成 RCE |
| 消息协议 | Kafka/RabbitMQ/MQTT 消费者、序列化器、消费任务 | 只用自有 topic/queue 和可识别 canary；先确认消费，再停止，不 ack 他人消息 |

## 4. 身份和链路矩阵

根据已有授权、对象和具体假设选相关状态；不要求补齐全部身份或先取得管理员/容器权限。其中一项被拦不代表其它状态可判死：

| 状态 | 需要的证据 |
|---|---|
| 未登录 | 入口是否可达、工具/脚本配置是否泄露、响应是否包含明确未认证错误 |
| 普通账号 | 自有租户内一次固定标记或算术结果；执行身份、目录和能力 |
| 管理员/维护角色 | 与普通账号对照；只读能力扩大不等于已执行命令 |
| Worker/沙箱 | 实际 worker 主体、隔离边界、出网能力；不能把 `uid` 或固定欢迎词当 root 证据 |
| 跨租户 | A/B 自有账号与自有对象；只能验证最小可区分标记，不读取第三方数据 |
| 异步链 | 提交、队列/状态、worker 执行、回调/结果四个时间点；只触发一次并保存 correlation id |

## 5. 工具路由和记录

- 真实请求和差分：`capx` 抓取、`apitest.httpRaw`/`diffResponses` 重放；先用 `apitest.executionSurfaceInventory` 离线盘点，再用 `apitest.safeExecProbePlan` 生成无害计划；`fuzzApiEndpoints` 只接受本矩阵的无害 canary，禁止把网上 EXP 原样作为 payload。 使用 Fuzz 时以真实请求 `endpoints[].request` 保留 headers/body/原参数，按单个输入位做变体；查询型 POST 声明 `execution.effect=query` 与依据，受控写还需测试对象、恢复计划和预算。基线拒绝、deferred 或 partial 不计已测；工具信号只供复核，不确认执行或越权。 路径变体须用 `pathReview` 明确同功能对象 ID 位或精确新 pathname 的独立执行依据，不能继承原接口的查询说明。
- JS/源码和组件版本：`js-reverse`、`ascgo`、`extractSecrets`；关键词命中只能建立 candidate，必须追到校验和 sink。
- 异步流程：使用自有对象/队列，记录提交 ID、状态变化、worker 身份和清理结果；不得并发轰炸或消费未知消息。
- 数据库/消息工具：默认只读；受控写按具体对象、恢复/一次性销毁方式及可观察终态执行，不声称远端异步副作用可由本地事务自动回滚。禁止把 `executeWorkflow` 当远程执行器，它只用于本地受控签名、解码和差分逻辑。
- `executionSurfaceInventory` 是关键词候选器，`safeExecProbePlan` 是离线计划器；返回的算术、回连或身份计划不等于做过验证。AI 结合消费者选择精确请求、预算、正常/应拒绝对照及观测，然后保留实际结果。工具没有适配的语法/协议时用已有精确调用补齐，不计假覆盖。

每个 case 记录适用的链路与证据字段：`surface`、`source`、`normalizer`、`sink`、`auth_state`、`worker_identity`、`probe_kind`、`request_ref`、`response_ref`、`oast_ref`、`cleanup_ref`。未使用的取证通道留空，不为填字段额外探测。状态按 `rules/research-evidence.md` 分开：

- `coverage_status`：`pending/testing/tested/blocked/not_applicable`；受阻时记录 `blocker/recovery_condition/next_step` 与可独立推进的分支。
- `finding_status`：`candidate/source-confirmed/reproduced/not_reproduced`；仅基线或没有漏洞假设时省略或为 null。`source-confirmed` 指源码根因；尚未验证不等于 `not_reproduced`。
- `validation_level`：实际已取得的 `static/local_harness/client/backend` 层级，以及版本/环境。`blocked` 与 `not_applicable` 不填入发现状态。

## 6. RCE 判死门槛

“无入口/不适用”只覆盖已审查的具体功能、版本与身份范围：结合可得的主流程、抓包、JS/源码、组件和错误线索，说明为什么相应输入或执行消费者不存在/不适用。矩阵用于查漏，不要求对不存在的功能逐类发送探针。

有具体执行假设时，依据正常基线与消费者选择可区分的动态或等价静态证据，记录执行身份和实际边界。缺登录态、签名、异步触发、自有对象或恢复条件时记 `pending/blocked` 及恢复条件；不能将未测试分支写成不适用。

“没有 `cmd` 参数”“抓包没看到”“WAF 405”“需要登录”“只回 500”“没有回显”都不能单独作为 RCE 判死理由。确认当前假设所需的执行与越界证据后停止扩大影响；报告按实际证据定性，不要求继续提权或读取凭据。

## 7. 扩展攻击面目录

下面这些面经常没有明显的 `exec` 字段，却能把不可信输入交给执行器。看到对应产品或业务动作就建立 candidate；不要因为没有现成 payload 而跳过，也不要把产品存在本身写成 RCE。

### 7.1 Web 渲染、文档和媒体

- HTML 转 PDF、网页截图、邮件预览、合同/发票/证书生成：检查浏览器自动化、模板渲染、远程 URL、脚本执行开关和本地文件访问。
- Markdown、LaTeX、MathJax、SVG、二维码/条形码、字体、ICC/PSD、CAD/3D、字幕和音频元数据：检查原生解析器、外部命令、include/import 和异步转换 worker。
- Office/OLE、宏、DDE、PDF/EPS/PS、OCR、电子签章、电子发票和印章文件：检查转换链、宏策略、临时目录和回调。
- 压缩包、镜像、备份、主题、模板、插件和模型包导入：检查 ZIP/TAR/7z/JAR/WAR/OCI 解包、符号链接/硬链接、安装脚本、初始化钩子和覆盖路径。
- 头像、富文本、评论附件、客服文件、群聊媒体、在线预览和批量导入：检查保存后由管理员、索引器、审核器或通知服务二次处理。

### 7.2 查询、规则和数据处理

- Elasticsearch/OpenSearch ingest、Painless/script、Solr Velocity/脚本、Kibana 可视化、Logstash filter。
- Mongo `$where`/map-reduce、Redis Lua、ClickHouse `url`/`file`/外部表、Druid expression、Trino/Presto/Hive UDF、Spark/Flink SQL。
- GraphQL 自定义 resolver、过滤器/排序器、地理查询、正则替换、动态列、报表 calculated field、BI 公式和权限策略。
- 数据库管理台的导入/导出/备份恢复、存储过程、扩展加载、SQLite 扩展、数据库代理和查询重放。
- MLflow、Kubeflow、Jupyter、Notebook、Ray、SageMaker/Databricks/EMR：检查模型加载、Notebook kernel、任务参数、依赖安装和 artifact 解析。

### 7.3 CI/CD、制品和基础设施即代码

- Jenkins、GitLab/Gitea/GitHub Actions、Drone/Woodpecker、Buildkite、TeamCity、Bamboo、Azure DevOps、Argo Workflows。
- Runner 注册、构建 YAML、PR/MR 触发器、服务器端 Git hook、构建缓存、artifact 解包、镜像构建、Dockerfile/Compose、Kaniko/BuildKit。
- Nexus/Artifactory/Harbor/容器仓库：插件、脚本、镜像扫描、Webhook、复制任务、manifest/层解析和导入钩子。
- npm/pnpm、PyPI、Maven、Gradle、NuGet、RubyGems、Composer、Go modules、私有包镜像：安装脚本、依赖混淆、锁文件和构建用户权限。
- Terraform、Pulumi、CloudFormation、Helm、Kustomize、Ansible、Salt、Chef、Puppet、Packer：模板表达式、provider/plugin、plan/apply 和回滚钩子。

### 7.4 工作流、自动化和运维平台

- Airflow、Prefect、Dagster、DolphinScheduler、NiFi、Kettle/Pentaho、Luigi、Oozie、PowerJob、XXL-JOB、Rundeck、StackStorm。
- n8n、Node-RED、Activepieces、Windmill、Temporal、Camunda/Flowable/Activiti、低代码表单和规则引擎。
- Zabbix、Grafana alerting、Prometheus/Alertmanager、Nagios/Centreon/Cacti、监控自定义脚本、告警 webhook 和自动修复动作。
- 工单/客服/审批系统的自动化规则、SLA 动作、机器人、脚本化通知、批量操作、数据同步和重试补偿。
- 备份/恢复、迁移、清理、日志轮转、远程诊断、升级、补丁、证书续期和密钥轮换任务。

### 7.5 中间件、协议和消息消费者

- Java RMI/JMX/Jolokia、T3/IIOP、AJP、Tomcat Manager、WebLogic/GlassFish/Payara 管理面、PHP-FPM/CGI、uWSGI/gunicorn 管理面。
- Hessian、Kryo、AMF、Avro、Thrift、Dubbo、gRPC 自定义 codec、Protobuf Any/type URL、GraphQL multipart 和 WebSocket 二进制消息。
- Kafka Connect/Streams、RabbitMQ plugin/management、ActiveMQ/Artemis、RocketMQ、Pulsar、NATS、AMQP/MQTT 消费者转换器。
- Hadoop YARN、Spark/Storm/Flink、Hive、Presto/Trino、Zookeeper、etcd、Consul、Nomad、Vault、Rancher。
- Elasticsearch/Solr 更新处理器、摄取管道、脚本字段、查询模板、备份恢复和远程仓库/快照。

### 7.6 云、容器和集群控制面

- AWS Lambda/Batch/Glue/Step Functions/CodeBuild/SageMaker，Azure Functions/DevOps/Data Factory，GCP Cloud Run/Functions/Build/Workflows，及各云的 Notebook/作业服务。
- 函数层、依赖包、容器镜像、事件源、定时器、日志订阅、构建触发器、服务账号和工作负载身份。
- Docker/Podman API、containerd/CRI、Kubelet、Kubernetes API/Dashboard、Helm/Operator/Admission、ArgoCD/Flux、Knative、OpenShift。
- 云存储事件、对象处理函数、CDN 边缘函数、API Gateway 集成、消息触发器和跨账号回调。
- 云元数据、内部控制面、CI runner、镜像仓库和 secrets manager 只作为链路节点，先证明访问边界，再判断是否存在执行 sink。

### 7.7 客户端、桌面和移动运行时

- Electron/CEF：自定义协议、`nodeIntegration`、preload、IPC handler、远程调试端口、自动更新和插件加载。
- Android：exported Activity/Service/Receiver/Provider、WebView JS bridge、Intent/deep link、动态 dex/so、插件/热更新、备份恢复和本地脚本。
- iOS/macOS：URL scheme、XPC/extension、App Group 文件、快捷指令/分享扩展、动态 framework 和更新包。
- RN/Hermes/Flutter/Unity/WebView：JS/native bridge、脚本加载、资源包、调试接口、局域网控制和设备配网。
- 本地代理、桌面同步器、浏览器扩展、IDE 插件、终端助手和远程控制客户端：检查协议命令、文件处理和更新签名。

### 7.8 组合链与二阶触发

- 路径穿越/LFI → 日志、配置、模板、会话或插件文件 → 解释器/加载器。
- SSRF → JMX/Jolokia、Docker/Kubelet、Redis、RabbitMQ、Solr/ES、Zabbix、YARN、ArgoCD、内部 CI/RPC。
- 原型污染/类型混淆 → Node `child_process`、模板选项、路由/权限配置。
- SQL/NoSQL 注入 → 文件写入、扩展/UDF、查询脚本或数据库作业。
- XSS/存储内容 → 管理员浏览器、Electron/CEF、富客户端调试桥。
- 上传/导入 → 对象存储 → 索引器/预览器 → 通知/审核 → 模板/脚本 sink。
- Webhook/回调 → 重试队列 → 连接器/模板/脚本 worker；保存一个值不执行，必须跟到消费者。

## 8. 按产品动作反查

| 动作 | 必查的执行面 |
|---|---|
| 预览、打印、截图、导出 | 浏览器、模板、URL 抓取、本地文件、转换器、异步 worker |
| 导入、恢复、迁移、同步 | 解包、反序列化、连接器、脚本、覆盖路径、队列重试 |
| 测试连接、添加数据源 | JDBC/ODBC/LDAP/Redis/消息/HTTP 客户端、驱动参数、回连 |
| 创建任务、发布流程、定时执行 | Script/Code/Exec 节点、worker、服务账号、租户边界 |
| 安装插件、主题、模型、驱动 | 包格式、签名、依赖安装、初始化钩子、更新回滚 |
| 构建、部署、扫描、发布 | Runner、Dockerfile、构建缓存、artifact、Webhook、镜像层 |
| 发送通知、审核、分享、评论 | 模板二次渲染、附件预览、管理员打开、异步回调 |
| 查询、筛选、报表、规则 | DSL、脚本字段、动态表达式、UDF、二阶查询 |
| 诊断、修复、备份、清理 | 子进程、远程 RPC、恢复钩子、脚本化运维任务 |

## 9. 长尾平台清单

这些平台不一定直接暴露执行参数，但其设计通常包含脚本、插件、构建、连接器或远程管理能力。命中指纹后先查版本和公开 API，再按本篇的安全探针验证：

- **虚拟化/私有云**：vCenter/ESXi、Proxmox、oVirt、OpenStack、OpenNebula、libvirt、LXD/LXC、CloudStack、Harvester。
- **网络/安全设备**：防火墙、VPN、WAF、负载均衡、SDN、路由器、交换机、无线控制器的配置导入、诊断命令、升级包、脚本模板和远程支持通道。
- **企业协作/业务平台**：ERP/CRM/HR/OA 的报表设计器、邮件合并、审批脚本、打印模板、数据接口、插件市场、批量导入和自动化规则。
- **CMS/电商/内容平台**：主题/插件/小程序包、页面构建器、短代码、广告/推荐规则、支付回调、图片水印、视频剪辑、直播转码和内容审核 worker。
- **代码质量/安全平台**：SAST/DAST、扫描器、SBOM、依赖审计、规则脚本、报告模板、Burp/ZAP/IDE 插件、远程扫描 Runner 和结果导入。
- **浏览器自动化**：Browserless、Selenium Grid、Playwright/Puppeteer 服务、远程 DevTools、截图/录制服务、浏览器扩展和自定义协议。
- **数据科学/模型服务**：JupyterHub、JupyterLab、MLflow、Kubeflow、KServe、BentoML、TorchServe、TensorFlow Serving、模型仓库、特征工程和数据标注任务。
- **日志/可观测性**：ELK/OpenSearch、Graylog、Loki、Splunk、Jaeger、Zipkin、OpenTelemetry Collector 的解析器、管道、脚本处理器、告警动作和数据源插件。
- **地图/媒体/专业文件**：地图瓦片/地理处理、GeoServer、PostGIS 导入、GIS 样式、CAD/BIM、科学数据、医学影像、DICOM、音视频转码和字幕处理。
- **物联网/边缘**：设备影子、规则引擎、OTA、固件/配置导入、协议网关、边缘函数、局域网发现、MQTT/CoAP/Modbus/OPC-UA 适配器。
- **游戏/实时服务**：脚本热更新、地图/资源包、Replay/回放解析、房间规则、机器人、插件、WebSocket 二进制协议和服务端 mod 加载。
- **邮件/文件协作**：邮件网关、日历/会议、网盘预览、在线 Office、电子签章、OCR、归档检索、全文索引和病毒扫描队列。
- **供应链与更新**：自动更新器、差分包、签名验证、镜像同步、代理缓存、依赖代理、构建产物解压、安装器自定义动作和回滚脚本。
- **远程桌面/终端**：WebSSH、WebRDP、串口/带外管理、跳板机、堡垒机、命令审计、会话回放、文件传输和脚本分发。
- **身份与策略**：SSO/IDaaS 的映射规则、SCIM/Webhook、条件访问、动态组、风险策略、认证器插件和同步脚本；重点看低权用户能否写入后由高权 worker 执行。

长尾平台只做“命中→验证→停止”，不把平台名称当成漏洞；版本、配置和执行身份必须能对应到实际请求或服务端证据。
