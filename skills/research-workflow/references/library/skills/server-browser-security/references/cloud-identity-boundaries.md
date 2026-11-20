> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 工作负载隔离与云身份边界

用于服务端浏览器、截图/PDF/预览服务的部署审计及已有证据复核。可从任意一跳开始；审查云权限不以取得浏览器或容器 RCE 为前提。
输入使用当前任务已获准的 deployment、IaC、策略完整导出、运行配置、管理员提供的受控角色材料和已有审计记录。
这里分析的是权限前提和影响范围，不生成浏览器利用、元数据取钥或借临时凭据执行云命令的步骤。

按实际厂商读取对应权限分支：AWS/阿里云使用下方的身份与策略评估；Azure 转到 [Azure 身份与 RBAC](#azure-身份与-rbac)；GCP 转到 [GCP 身份与 IAM](#gcp-身份与-iam)。跨云材料分别建立身份关系和结论，不套用同一套 JSON 字段或权限合并规则。厂商机制与支持范围会更新，以下官方资料核对日期为 2026-10-17；执行新审计时按具体产品和版本复核。

## 先把边界画清

分别记录网页执行上下文、浏览器进程、容器/Pod、节点/实例和云账号；节点间只连接有证据支持的关系。
浏览器进程被控制，不自动证明突破操作系统沙箱；容器内代码执行，不自动证明已取得宿主机权限。
容器内 RCE 仍可能危及该工作负载可读的数据、会话和身份，不能以“在容器里”为由认定无害。
云角色被错误赋予管理能力是独立的授权问题；通过云控制面影响实例，不等同于内核级容器逃逸。

| 要回答的问题 | 合适的已有材料 | 不能替代的证明 |
|---|---|---|
| 浏览器实际在哪个工作负载运行 | 部署清单、镜像标识、管理员运行快照 | 仅有框架依赖名不能证明实际部署 |
| 工作负载绑定哪个身份 | 实例角色绑定、服务账号关联、角色信任关系 | 策略里出现角色名称不能证明已绑定 |
| 进程能否接触该身份 | 管理员提供的身份注入、挂载及网络隔离配置 | 实例有角色不能证明任意容器可使用 |
| 特定请求是否获授权 | 完整适用策略、请求上下文及受控评估记录 | 单段 Allow 不能证明有效权限 |
| 是否真的影响了指定资源 | 既有审计记录、隔离环境最小验证结果 | API 接收请求不能证明命令执行成功 |

## 核对工作负载身份

- 标明云厂商、账号、区域、工作负载标识、角色标识、材料时间和来源；不同环境的材料不得拼成一条已验证链。
- AWS EC2 的 instance profile 承载 IAM role，须检查实例到 profile 再到 role 的实际关联。[AWS EC2 角色](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/iam-roles-for-amazon-ec2.html)
- 阿里云 ECS 实例 RAM role 是实例的角色绑定；绑定事实和应用是否具有该角色访问路径分别记录。[实例 RAM 角色](https://www.alibabacloud.com/help/en/ecs/user-guide/attach-an-instance-ram-role-to-an-ecs-instance)
- Kubernetes service account、云工作负载身份、节点实例角色是不同对象；查已有配置中的关联，不按名称相似推断等价。
- STS 凭据有有效期，不意味着权限低。短期会话的权限仍需按角色和适用策略分析。[AWS STS 会话](https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_request.html)
- 不要求用户提交凭据值；角色标识、策略导出和环境关联足以开始静态审计。已有凭据不得自动验证、转存或用于后续请求。

## 判断有效权限

为每个候选能力确定主体、操作、资源和条件上下文；缺少任一关键项就记录缺口。
本节策略字段及组合示例针对 AWS IAM / 阿里云 RAM；Azure/GCP 按各自分支评估。
按提供材料逐项检查 `Effect`、`Action/NotAction`、`Resource/NotResource`、`Condition` 及适用的 `Principal`。
通配符值得审查，但是否过权还需与该渲染服务的业务所需权限、资源范围对照。

| 层次 | 核对内容 | 结论限制 |
|---|---|---|
| 身份策略 | 所有附加/内联策略、实际生效版本 | 名为 ReadOnly 或 FullAccess 不能替代内容 |
| 资源策略与信任策略 | 资源授权对象；谁可承担角色 | 能承担角色与角色可做什么分别评估 |
| 显式拒绝 | 对当前请求适用的 Deny | 匹配的显式拒绝优先于 Allow |
| 边界与会话策略 | 该主体/会话是否受限、完整策略 | 未提供不等于不存在 |
| 组织级限制 | AWS SCP/RCP 或阿里云资源目录管控策略是否适用 | 不将不同厂商机制机械套用 |
| 请求条件 | 区域、资源标签、来源、主体/会话条件等 | 未知上下文不能自行假定满足 |

AWS 权限计算依赖身份、资源及请求语境，边界和组织策略本身不授予权限。先确认实际适用层，再按官方规则组合，不能把所有策略简单做并集或交集。[AWS 策略评估](https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_policies_evaluation-logic.html)
同账号资源策略直接授予 role session ARN 与授予 role ARN 的限制规则不同；隐式拒绝与显式拒绝也不同。遇到这类材料需核具体主体，不能仅凭边界存在就判定已阻断。[AWS 权限边界](https://docs.aws.amazon.com/IAM/latest/UserGuide/access_policies_boundaries.html)
阿里云 RAM 需检查适用的管控策略、会话策略、身份策略及资源策略；角色承担另有信任关系要求。授权范围和资源条件同样要匹配。[RAM 策略评估](https://www.alibabacloud.com/help/en/ram/policy-evaluation-process)

仅拿到 Allow 片段时，输出“策略片段显示候选能力，effective permissions 待核”；不输出“已控制云账号”。
完整快照静态评估可以支持“在这些已列明条件下策略允许”，但不能替代实际可达性或执行结果。
管理员提供的模拟器结果也须保留输入、上下文和未覆盖策略层，不能视为线上执行证据。

## Azure 身份与 RBAC

先从部署导出还原主体路径，不从角色名或环境变量猜身份。至少把 tenant、运行资源的完整 resource ID、identity 类型，以及 Microsoft Entra 中的 principal/object ID 关联起来；user-assigned identity 还要保留其 Azure resource ID 与 client ID。client ID、principal/object ID、资源 ID 和显示名用途不同，不能互换。system-assigned identity 随所属资源生命周期管理；user-assigned identity 可同时绑定多个资源，故须逐个列出浏览器 worker 的实际绑定，不能由身份存在反推某个 worker 正在使用它。[Managed identities](https://learn.microsoft.com/en-us/entra/identity/managed-identities-azure-resources/overview)

按已有材料选择并走完对应身份路径：

| 路径 | 必须关联的现有证据 | 仍不能推出什么 |
|---|---|---|
| system-assigned managed identity | worker 资源快照中的 identity 类型和 principal ID → 同 tenant 的 service principal/object → 目标资源的 assignment | 资源支持 managed identity 或目录对象存在，不证明部署已启用，也不证明进程能使用该身份 |
| user-assigned managed identity | worker 的 `userAssignedIdentities`/等价绑定导出 → identity resource ID、client ID、principal ID → assignment；共享身份另列其它绑定资源 | 同名 identity、仅 client ID 或 IaC 中声明的未部署资源不能证明实际绑定 |
| Azure/外部 workload identity federation | 实际工作负载的 issuer/subject/audience 来源 → app registration 或 user-assigned identity 上的 federated identity credential → 对应 service principal → 下游授权 | 创建 federated credential 不等于交换成功，也不等于下游已授权；不通过实际换 token 来补静态证据 |

federated identity credential 的 `issuer`、`subject`、`audience` 按区分大小写的精确值核对，并保留 credential 所属对象。另核 issuer 属于哪个集群/外部 IdP、subject 是否只覆盖预期 service account/repository/workload、audience 是否对应目标云；宽泛 subject 或错绑到共享 user-assigned identity 是独立的信任面发现。[Workload identity federation](https://learn.microsoft.com/en-us/entra/workload-id/workload-identity-federation) 对 AKS 等场景，还应从已有 Pod/deployment、Kubernetes service account、OIDC issuer 及 federated credential 导出建立实际链；仅看到 service account annotation、某个 credential 或集群启用开关都只是一跳。

身份成立后再选择授权平面。Azure RBAC 管理 Azure 资源，Microsoft Entra 角色管理目录对象，应用/API permissions 管理相应下游 API；三者分别列主体、资源/受众和授权材料，不把其中一类角色当作另一类权限证明。[Azure 与 Entra 角色](https://learn.microsoft.com/en-us/entra/identity/role-based-access-control/custom-overview)

对每个候选 Azure 操作，按以下顺序从导出材料建立有效路径：

1. 写出请求的主体 object ID、操作、目标完整 resource ID、管理面或数据面，以及需要参与条件判断的请求/资源/主体属性。缺请求上下文时不猜条件结果。
2. 从目标资源向上列出 resource → resource group → subscription → management group 祖先链；收集各层直接及继承的 role assignments、适用的主体组关系，以及在证据时点实际 active 的限时/PIM assignment。仅有 eligible assignment 不按 active 授权计算。
3. 用 assignment 的 `roleDefinitionId` 解析证据时点的真实 role definition。`Actions - NotActions` 是该角色的管理面集合，`DataActions - NotDataActions` 是数据面集合；`NotActions`/`NotDataActions` 不是显式拒绝，另一个 assignment 仍可授予。`AssignableScopes` 只说明该定义可在哪里分配，不是已授予范围。[Role definitions](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-definitions)
4. 对每个适用 assignment 保留 scope、principal、role definition、起止时间、`conditionVersion` 和完整 condition。Azure RBAC 为叠加模型；较窄的 Reader 或带条件 assignment 不会削减另一个更宽 assignment。条件只过滤该 assignment 针对的支持动作，不能当作全局显式拒绝；条件引用的属性、动作或子操作无法由快照求值时记 `unknown`。[Role assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/role-assignments)、[Azure ABAC](https://learn.microsoft.com/en-us/azure/role-based-access-control/conditions-overview)
5. 收集目标及祖先 scope 的 deny assignments，核 `principals`、`excludePrincipals`、`Actions`/`NotActions`、`DataActions`/`NotDataActions`、是否适用于子 scope 及目标操作。Azure 管理的适用 deny 可阻断已有 role assignment；只看到名称、创建它的服务或局部导出不能判定命中。[Deny assignments](https://learn.microsoft.com/en-us/azure/role-based-access-control/deny-assignments)

Azure RBAC 的静态结论应附一条可复核的绑定路径，例如“worker resource ID → UAMI resource/principal ID → subscription 祖先上的 assignment ID → role definition ID/动作 → assignment condition → resource scope → 适用 deny”。缺失上层 assignment、deny、组关系、PIM 激活状态或条件上下文时，写成相应路径的 `unknown`，不要把已看到的 allow 当 effective permission。[Azure RBAC 评估](https://learn.microsoft.com/en-us/azure/role-based-access-control/overview)

只审已有资源/目录导出、受控评估记录和自有合成夹具；不请求 managed identity token，不执行 federated exchange，也不使用身份访问 ARM、Microsoft Graph 或业务数据来补链。

## GCP 身份与 IAM

先区分四类对象：运行资源、附着的 service account、工作负载池中的 federated principal，以及可能被 impersonate 的 service account。service account 既能作为获权主体，也能作为允许其他主体代表它的资源；“工作负载绑定”“谁可代表该账号”“该账号能访问什么”必须是三条有来源的关系。[Service accounts](https://cloud.google.com/iam/docs/service-account-overview)

从实际部署形态还原身份链：

| 部署形态 | 必须关联的现有证据 | 常见断链 |
|---|---|---|
| Google Cloud 资源附着 service account | worker 的完整资源名/项目号 → 部署快照中附着的 service account email/unique ID → 账号状态；若产品另有 OAuth access scopes 或服务级限制，也保留该层 | 项目里存在 SA、默认 SA 名称或 IaC 期望值不证明当前资源附着；附着 SA 不等于任意同项目 workload 都使用它 |
| GKE Workload Identity Federation | Pod/controller → namespace + Kubernetes service account → workload pool 中规范 principal/principalSet → 直接资源 binding，或 → 目标 IAM service account 上的 impersonation binding | 集群启用 WIF、KSA annotation 或 IAM SA 单独存在均不能补全整条链；direct access 与 impersonation 不合并 |
| 外部 Workload Identity Federation | pool/provider 所在项目号 → issuer、allowed audience、attribute mapping、attribute condition → 外部断言映射出的 subject/attribute → 规范 principal/principalSet → direct access 或 impersonation | provider 接受某发行者不等于任意 token 都满足映射/条件；pool 项目与目标资源项目可能不同，不能用 project ID 代替规范 principal 所需的 project number |

Google Cloud 内运行的 workload 通常以资源附着的 service account 为身份；GKE workload 也可用细粒度的直接 federated principal 或 service account impersonation。审核时只根据现有资源描述、Pod/ServiceAccount 清单和 IAM 导出确认实际选择，不读取本地 ADC、不生成 key、不请求 token。[Workload identities](https://cloud.google.com/iam/docs/workload-identities)

Workload Identity Federation 中，先审 provider 的信任面，再审授权面。保留 provider 类型、issuer、allowed audiences、attribute mapping 和 attribute condition 原文，使用证据中的外部 claims 推导预期的规范 principal/principalSet 及其覆盖集合；属性缺失或 CEL 条件上下文不足时保留 `unknown`。随后明确分支：

- direct access：规范 `principal://` 或 `principalSet://` 是否直接出现在目标资源或祖先 allow binding 中；联邦信任本身不授予资源权限。
- service account impersonation：联邦 principal 是否在目标 service account 的 allow policy 中获得所需代表权限，再把该 service account 作为新主体重新评估目标资源权限。前一跳成功不把目标 SA 的权限自动赋给整个 pool；后一跳授权也不反证前一跳成立。

规范 principal 使用 pool 所在项目的 project number，并按 subject/group/attribute 路径精确匹配；向整个 pool 的 principalSet 授权要按其真实覆盖面评估。[Workload Identity Federation](https://cloud.google.com/iam/docs/workload-identity-federation)

对每个候选 GCP permission，建立以下有效策略路径：

1. 写出当前 principal、精确 permission、目标 full resource name、请求时间以及条件会用到的资源/请求属性。role 名是 permissions 集合的来源，不能代替具体 permission。
2. 还原 organization → folder（可多级）→ project → service resource 的实际祖先链，收集每层适用 allow policy。effective allow 是资源本地与祖先 bindings 的并集；子资源较窄或空的 policy 不能撤销祖先授权，每个 binding 独立求值。[Allow policies](https://cloud.google.com/iam/docs/allow-policies)、[资源层级](https://cloud.google.com/iam/docs/resource-hierarchy-access-control)
3. 对每个 binding 解析成员是否覆盖该 principal、证据时点 role 实际包含的 permissions，以及完整 CEL condition。条件仅限制该 binding；另一个无条件或条件成立的 binding 仍可授权。资源类型不提供某属性、条件版本/表达式或请求上下文不足时，不自行判 true/false。
4. 收集 organization/folder/project 附着并向目标继承的所有 deny policies，核 denied principals、exception principals、denied permissions/permission groups 和 condition。适用 deny 在 allow 前求值；deny condition 为 true 或无法求值时规则会生效，但仍须先证明 principal、permission、attachment point 和继承都匹配。仅对 deny 支持的 permissions 作阻断结论。[Deny policies](https://cloud.google.com/iam/docs/deny-overview)
5. 若有 Principal Access Boundary（PAB），核 policy binding 覆盖的 principal set、binding condition、eligible resources 以及 enforcement version 对该 permission 的支持。PAB 不授予访问；同一主体适用多个 PAB 时 eligible resources 是各策略允许资源的并集，只要一个适用 PAB 使该资源 eligible 就不由 PAB 阻断，不能套成 AWS permissions boundary 的交集。permission 不在 enforcement version 支持范围或主体不受任何 PAB 约束时，也不能写“已由 PAB 阻断”。[PAB](https://cloud.google.com/iam/docs/principal-access-boundary-policies)

最终给出一条可复核路径，例如“Pod/KSA → mapped federated principal → service account impersonation binding → SA unique ID → folder/project allow binding → role permission + condition → inherited deny/PAB → target full resource name”。缺任一跳时，该跳为 `unknown`，其余已证关系保留。Organization Policy、VPC Service Controls、产品自身 ACL、OAuth scope 和 IAM 是不同执行层，分别记录；IAM allow 不能单独证明请求可达或业务动作成功。

Azure/GCP 均只用现有配置、管理员策略快照、已有审计与自有受控夹具判断。可用合成主体/资源检验离线求值和正常解释；不调用 credential exchange，不取 token，不执行 impersonation，也不运行云管理命令补全链路。策略允许、身份可用、网络/产品限制和实际效果分别记录。

## 云命令管理能力的独立前提

阿里云云助手权限可按区域、实例、命令等限定；查看或创建命令不自动意味着可对任意实例执行。[云助手授权](https://www.alibabacloud.com/help/en/ecs/user-guide/use-ram-to-implement-permission-control)
出现 `ecs:RunCommand` 或 `ecs:InvokeCommand` 时，只作为策略审计对象，继续核对目标资源、条件及相关权限覆盖；不要生成调用代码。
检查管理员材料中目标实例的状态、Agent 安装/健康状态，以及执行身份与操作系统前提。
`RunCommand` 是异步操作；请求成功不能证明目标命令成功，实例运行状态和预装 Agent 也是前提。[RunCommand 前提](https://www.alibabacloud.com/help/zh/ecs/developer-reference/api-ecs-2014-05-26-runcommand)
已证明单一测试实例上的能力，不可推成全账号、跨区域或生产集群能力。
未取得云管理执行证据时，仍可提出角色过权修复建议；将配置风险与完整攻击链成立分开写。

## 容器与 Kubernetes 配置审计

从实际部署材料核对以下配置，并注明“声明值”与“已观察生效值”的差别：

- `runAsNonRoot`、`runAsUser` 及文件访问权限；非 root 是加固措施，不证明隔离绝对可靠。
- `privileged`、Linux capabilities、`allowPrivilegeEscalation` 和 `seccompProfile`；检查能力组合及运行时约束。
- 宿主命名空间、敏感宿主挂载、运行时管理接口挂载、服务账号令牌挂载与跨工作负载共享路径。
- 出站访问策略、身份注入渠道和元数据访问限制；通过配置审查发现缺口，不向真实元数据服务探测。

`allowPrivilegeEscalation: false` 控制进程能否获得比父进程更高的权限，不能替代所有隔离措施；容器级与 Pod 级 security context 的适用范围也需区分。[Kubernetes Security Context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)
用目标集群版本对应的 Pod Security Standards 对照宿主访问、权限提升和 capabilities；缺少某项加固是配置发现，不能直接写成已逃逸。[Pod Security Standards](https://kubernetes.io/docs/concepts/security/pod-security-standards/)

## 受控验证与收口

沿用会话中已有授权、环境和测试边界，不为已授权的本地静态审计重复索要许可。
该分支在线上不自动读取或验证凭据，不触发云命令或横向执行；可继续分析管理员提供的策略与审计材料。
已授权隔离实验环境仅做最小无害验证，例如单个预建测试对象的预期允许/拒绝对照或合成审计事件核验；不读取真实业务数据，不扩大到其它资源。
验证记录注明执行主体、环境、受控资源、预期、实际结果与时间；仅记录“已发生且有证据”的事实。
同一策略快照、主体和请求上下文无变化时，复用评估结果；只有新增策略、资源或上下文证据才重新测试。
材料尚可补齐时，验证分支标 `pending`；当前环境或授权不能支持所需验证时标 `blocked`，说明具体缺口和可继续的静态审计。这是覆盖/验证状态，发现状态仍按已有证据保留candidate或相应已证层级，不是结束其它独立审计分支的理由。

## 最小证据输出

| 关系/候选能力 | 已有证据与时间 | 正常解释/限制 | 结论及下一项缺口 |
|---|---|---|---|
| 渲染服务与角色关联 | 部署及绑定导出 | 可能是独立受限工作负载角色 | 关联已证实，进程可用性待核 |
| 云命令候选权限 | 策略版本及匹配语句 | 可能被 Deny、条件或资源范围限制 | 仅候选能力，待完整适用策略 |
| 容器隔离配置 | Pod/容器清单与运行快照 | 声明未必对应当前部署 | 配置风险或已确认边界，分别陈述 |

每条发现写清业务预期、实际偏离和证据强度；明确排除测试角色本就应有权限、已下线策略、错误环境关联等正常解释。
没有权限越界证据时保留为加固建议；不要为凑完整链补写未发生的动作。

## 修复建议的对应关系

- 渲染工作负载使用独立角色，按业务最小化操作、资源和条件；移除不需要的云命令管理权限。
- 隔离渲染任务、敏感数据和身份通道，限制出站流量及不需要的元数据访问；调整前核查合法身份提供链依赖。
- AWS 可按工作负载需要限制或禁用 IMDS，使用其支持的防护配置；仅要求 IMDSv2 不代表已阻断进程内任意代码的身份访问。[IMDS 配置](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-options.html)
- 采用非 root、最小 capabilities、合适的 seccomp 与宿主挂载限制；保持浏览器、容器运行时及隔离层补丁更新。
- 针对越出业务职责的云 API 行为设置审计告警；修复后用原受控样本验证允许业务仍可用、被收紧能力被拒绝。

官方来源核查日期：2026-10-17。以上是审计判据；实际厂商、服务、版本和策略语义变更时按对应官方文档复核。
