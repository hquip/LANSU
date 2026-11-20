> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# K8s / 容器隔离与逃逸边界复核

已有组件暴露、容器执行、部署清单、运行配置、挂载或权限策略即可进入材料审计，不要求先拿 shell。无相关线索时不按端口清单补扫。公网 Docker 暴露另参考 [信息泄露专题](info-leak-test.md)，服务端浏览器参见 [server-browser-security](../../server-browser-security/SKILL.md)。

目标是核真实调用者、工作负载、节点和云身份间的能力边界。容器内 root、危险挂载、特权能力或一个版本接口是线索，不直接写“宿主 root/集群接管”；不以读取真实 token、Secret 或宿主敏感文件作默认证明。

## 一、暴露面识别与范围

仅使用已观察的在册地址、UI/调用路径或部署材料，区分 apiserver、kubelet、etcd、Docker API、Dashboard、代理和指标服务。端口号不等于服务或权限，版本/健康接口公开也不自动是漏洞。实际 TLS、认证、代理转发与服务主体分别记录。

匿名、普通身份、工作负载身份和管理身份分开核。缺凭据不猜测、不借用已泄露的真实凭据补条件；已有授权测试身份按正常/应拒绝对照调查。配置材料中的身份/权限可独立静态分析。

## 二、kube-apiserver 匿名 / RBAC

从授权配置、审计日志或受控 namespace 的正常/应拒绝对象核认证与授权。分别记录资源、verb、namespace、对象和调用身份，不从一个 200 或公开 API 目录推断 cluster-admin。

优先授权测试资源或固定 canary，不列出全命名空间真实 Secret，不抽取 SA token、仓库凭据或数据库密码。角色绑定/权限表说明“策略允许什么”，实际调用、准入、网络和工作负载策略另有前提；不把可 create pods 直接等同于可创建特权 Pod。

只对已有授权的测试身份和对象验证最小能力；非预期资源访问、执行及配置写能力分别定性。有效拒绝只否定当前身份/对象/动作假设，不能说明其它身份安全。

## 三、kubelet 与运行时接口

分别核证书、匿名认证、授权模式、节点代理与实际工作负载归属；指标或 Pod 元数据与 exec 能力不同。用受控工作负载和固定标记建立允许/应拒绝对照；未经授权的真实业务容器不作为执行靶。

只返回方法、版本、状态或权限错误不证明命令执行。真实后端执行需请求、目标工作负载、调用/任务 ID、后端结果及身份归因；uid=0 只说明该运行环境中的 UID。不要读取容器 token/环境实钥去证明执行。

## 四、etcd、身份与凭据边界

etcd 健康检查不能证明能读集群数据。授权隔离集群中使用单个测试 key/canary 核范围与允许/拒绝，不扫描 /registry 或导出 Secret 前缀。真实配置或备份暴露按已证内容独立记录，不要求进一步使用凭据横移。

已知 SA、证书或云角色的存在不说明其有效权限。优先审来源、受众、有效期、RBAC/IAM 策略与预期使用者；动态验证只用明确授权的测试凭据和受控资源，日志/报告脱敏。自审权限结果是策略线索，不能替代目标操作与准入条件的证据。

## 五、容器内 → 集群边界

先审已有部署与最小运行时材料，避免打印整个 env、文件系统或凭据目录内容：

| 线索 | 需核关系与替代解释 |
|---|---|
| uid/capabilities、user namespace | UID 映射、实际进程与允许系统能力；容器 root 可能映射宿主非特权用户 |
| PID/mount/network namespace | 宿主与容器的实际 namespace 关系；hostPID/hostNetwork 各只说明相应共享条件 |
| hostPath/bind mount、设备、运行时 socket | 源路径、读写属性、访问权限、暴露 API 与主体；路径名字像 /host 不证明宿主映射 |
| seccomp、AppArmor/SELinux、只读挂载 | 实际生效策略及所限制的操作；存在配置字段不等于当前进程受其约束 |
| 调用链/控制面 | Session/项目/namespace/worker 归属；低权编辑配置和高权 worker 消费应逐跳核授权 |
| 内核/runtime 版本 | 实际构建、补丁、特性及可达操作；版本字符串不自动证明已知漏洞适用 |

可见某能力只建立具体候选。默认能力精简、未见某 socket 或一次拒绝也不证明所有隔离路径安全。已证正常能力可正常收口；缺材料/受控对象保留 pending/blocked 和下一观察。

## 六、实际逃逸验证的授权与最小计划

本节约束实际跨宿主/节点验证；已有源码、配置、修复差异和自有隔离副本分析可继续，不需要先突破边界。

1. **建立假设**：记录输入/能力、实际消费者、预期越过的边界、当前证据与替代解释。宿主挂载暴露、控制面越权、内核/runtime 缺陷分别立 case，不混称“逃逸”。
2. **复用已有明确授权**：尚无授权时，交付具体可审的验证计划供用户报备。记录 authorization_ref、允许目标/环境、动作范围、时间窗口、最大尝试、停止与清理方式；报备提交不等于已获准。
3. **优先隔离验证**：在目标前提匹配的一次性测试实例，由环境所有者预置无敏感 host canary。执行主体、容器/节点及 host canary 映射必须有独立证据，不能只看 hostname 或 uid。
4. **按已获准计划验证**：只核能区分原假设的最小边界效果；无授权不自动 mount/nsenter、创建特权资源、改 RBAC、修改宿主配置或获取云凭据。当前授权已覆盖的动作不重复索要许可。
5. **分别收口**：hostPath 访问、运行时 API 控制、namespace 进入和宿主代码执行是不同能力；只写实际已证层级。不要求 SSH、反弹 shell、持久化、读取敏感文件或横向访问。
6. **恢复与状态**：保存真实结果、版本、时间线、canary 与恢复/实例销毁证据；隔离复现不冒充线上复现。失败先核前提/观测，未知不写证伪。

探针充分后停止扩大该效果，独立控制面/租户权限问题仍按原范围调查；未逃逸不抹去已证明的越权或配置缺陷。

## 七、云托管身份

节点角色、工作负载身份、控制面身份和用户凭据分开关联。云 API 身份查询只证明该凭据主体，不证明集群管理、任意资源访问或宿主权限；临时凭据也不自动是低权限。

优先已有 IAM/RBAC/部署材料、官方验证设施和授权测试角色，不读取真实云元数据凭据或尝试跨账号权限来补链。SSRF 行为按 [SSRF 专题](ssrf-test.md) 及官方目的地规则独立评估；元数据读取、授权缺陷、控制面操作与 OS 执行不能合并为一个已复现事实。

## 记录与报告

保留 input→consumer→identity→boundary→effect 链路、正常/应拒绝对照、版本/部署来源及恢复条件。状态沿用：
- coverage_status：pending/testing/tested/blocked/not_applicable；
- finding_status：candidate/source-confirmed/reproduced/not_reproduced，无安全发现的正常观察可省略；
- validation_level：static/local_harness/client/backend，并说明环境。

tested 只覆盖实际动作/材料范围，不保证无其它漏洞。not_reproduced 仅用于有效前提和观测下实际反驳的具体假设；缺身份、授权或 canary 不能写证伪。报告遵循 [项目报告规则](../../../rules/vuln-report-format.md)，不以端口、root 字样或凭据存在宣称集群接管。

## 官方依据

- [Kubernetes RBAC](https://kubernetes.io/docs/reference/access-authn-authz/rbac/)。
- [Kubernetes Security Context](https://kubernetes.io/docs/tasks/configure-pod-container/security-context/)。

