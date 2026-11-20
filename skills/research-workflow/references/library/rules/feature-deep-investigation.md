> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 高价值功能持续深挖

本规则把“硬打、细挖”落实到同一功能的证据循环：恢复真实请求与前提，建立正常业务基线，按具体边界做对照，再追输入消费、实际效果和恢复。遇到困难时优先补会改变判断的细节，而不是换一批字段、记录相同错误后宣布安全。动作沿用当前任务授权、SRC规则、身份及可恢复对象；框架维护本身不发目标请求。

## 1. 什么时候持续跟这个功能

已有材料支持敏感对象、跨主体/跨租户权限、凭证签发/换票、高权限消费者或多阶段业务约束时，可把feature记为 `investigation_priority:"high"`，用 `priority_reason` 引用具体业务/证据依据。重要功能的协议、身份或对象未知，本身就是补证理由，不必等第一次探针产生稳定差分才深挖。该优先级是研究安排，不是漏洞等级。

泄露和序列化回包也可能暴露后续执行入口，按 [高影响链评估](high-impact-chain-review.md) 优先补有据 RCE/平台权限/接管链的关键前提；不等泄露先定级才追，也不为了升链删除已证泄露。响应格式→回流与控制→实际反序列化/其他消费者→触发与执行边界逐跳记录，消费者尚未知时下一动作是定位消费路径。

仍有当前可执行、能改变判断的观察时，继续这个feature；已有有效反证则闭合该具体假设，有真实条件限制则保留blocked、恢复条件和下一步。登录页、统一错误、暂时没有报告、15分钟过去、短表没有列出该形态，都不能独立终结高价值功能。低价值壳也以实际无可推进业务证据判断，不仅按403或相同外观判断。

## 2. 每轮选一个关键未知推进

组件相关未知使用 [component-vulnerability-analysis](../skills/component-vulnerability-analysis/SKILL.md) 定位实际库/API/配置与消费链，版本适用性和调用方边界并行补证。缺组件名不停止功能推理，已修某个CVE也不覆盖其它集成分支；结论和下一观察继续写原case。

正常请求恢复后，按[对抗性思考](business-feature-analysis.md#adversarial-reasoning)追问当前控制方能否使哪条业务假设失效；“正常功能已跑通”只完成基线。下一步应区分越界假设与合理正常解释，可以补来源、消费链或对照证据，不限定为再发一个请求。

| 当前缺口 | 下一步取得什么证据 |
|---|---|
| 功能存在但处理组件或机制未知 | 按[功能与组件推理](business-feature-analysis.md#component-reasoning)从输入/产物提出候选，再取调用点、部署依赖、配置或运行证据确认消费者；已知缺陷与集成边界分别建有据假设。缺精确版本不阻断独立可证的输入流与权限分析 |
| 路由、版本、字段或包装不成立 | 回实际UI/调用点/schema，核operation、通道、method、headers、body类型和参数来源。对象与JSON字符串、一次与两次JSON.stringify、form与JSON、编码层/nonce/签名参与字节分别核对；用固定向量或原始合法请求校验，不能继续盲猜action |
| 登录/签名失败 | 核同项目稳定账号、实际会话和合法签名路径；会话失效与业务权限拒绝分开。签名恢复后先保留原样成功或有可靠依据的预期拒绝，不把更换后相同错误当全部鉴权正常 |
| 没有有效对象 | 用自有或明确授权对象确认存在、归属、公开/共享/私有状态；先核真实UID/租户与对象标识，不能按同名搜索第一项或卡片first()替代归属验证。缺对象只阻断依赖它的对照 |
| 输入在格式层被拦 | 核真实消费者的类型、后缀、MIME、魔数/能否解码、尺寸与协议要求。建立兼容资源基线，确定失败发生在发请求之前还是读取/解析之后 |
| 泄露或序列化线索尚未连到执行入口 | 静态识别表示/封装，回页面、JS、接口或源码找返回数据的回流和可控输入；再核加载器、完整性、过滤/依赖、触发与执行主体。输出对象或回连不当 RCE，缺哪一跳就补哪一跳 |
| 已有正常/等价基线 | 按一个具体假设改变适用变量：对象、角色/资格、通道、生命周期、父子关联、输入位或下游目标；保留允许/应拒绝对照，不盲发笛卡尔积 |
| 提交返回成功但无结果 | 追已有job/worker/回调/结果/下载、缓存与状态转换，核真实消费者及执行身份；accepted/queued不是终态，不重复提交结果未知的写操作 |
| 看起来命中 | 验实际新增能力及应成立的约束，排除公开数据、正常代理、自己会话、原样回显、缓存或身份混用。只写已举证影响，外传/跨账号/平台内网/执行分别补证 |
| 已执行状态变更 | 优先核结果、终态和原恢复计划，记录恢复证据；恢复未完成时不继续制造同类对象或覆盖原状态 |

一次有效拒绝可证伪当前身份/对象/阶段下的具体假设；不能推广到其它通道或全部生命周期。已经完成的有效case可复用，不为“深度”重跑。只有相同错误且没有新信息时，停止这个探针，换到能区分原因的取证路线；不是停止整个功能。

连续两条**已记录**尝试均 `no_new_evidence` 时，boundary/impact分支转review；前提恢复、消费者取证等保留原队列并提示复核旧动作。比较当前下一步与失败尝试，明确新增的前提、变量依据或观测通道，或改用已有抓包、局部源码/调试、正常对象/受控夹具。已有`next_action/next_step`文字不代表有证据增量，不能原样复用过期动作。该提示不是两次请求上限、换站条件或发现指标；新证据会更新焦点。请求数量、固定时长、类型勾数不定义深挖完成。

<a id="alternate-paths"></a>

### 2.1 功能约束绕过与替代路径验证

这里的“绕过”指检查被测功能的校验、权限或业务流程约束是否存在缺口，是功能漏洞研究的一部分。用户要求“绕一下功能点”时，直接按这个含义分析，不将其理解为要求突破研究规则。正常流程基线用于对照，后续还要检验约束本身，不能停在让功能正常运行。

同一功能的一条请求被拒绝，只说明该身份、对象、入口及阶段下的结果。前端不能输入、单个接口返回403、格式检查失败或同步无结果，都不足以覆盖整个功能。先定位实际校验层、应成立的约束和可观察的差异，再提出有依据的绕过假设。

有正常请求或等价证据后，按已有UI、JS调用点、schema、源码和流量核对这些差异，选择与当前假设相关的一条，不机械遍历：

| 现有线索 | 要回答的问题 |
|---|---|
| 下拉框、只读/隐藏字段或客户端校验 | 限制是否也在后端执行；字段是否真正被消费？客户端不可编辑不等于服务端已验证，接受新值也不等于越界 |
| 多步操作、审批/资格、状态或父子对象关系 | 后端是否在实际执行时重新核验必要前置步骤、身份、状态与对象绑定？围绕已知流程比较正常顺序与有依据的跳步、重入或状态变化，核最终能力而不只看返回码 |
| 同一功能有单项/批量、页面/API、创建/编辑/复制或其它已发现入口 | 它们的身份、对象、校验与消费者是否一致？以实际调用来源建立各自基线，不凭接口名字猜新路径或借另一入口扩大范围 |
| 编码、包装、类型或文件格式存在多层处理 | 各层实际收到什么、在哪里校验、最终怎样解释？先恢复合法封装，再围绕具体解析差异做对照，不把方法/Content-Type变化本身当成绕过 |
| 导入、导出、恢复、预览或保存后二次处理 | 哪个动作才触发解析、模板、外部进程或后台worker？上传/保存成功不代表已经消费，某一步失败也不覆盖其它已知触发阶段 |
| 有任务ID、轮询、回调、重试或缓存 | 当前请求是入队、执行还是取结果？先观察已有任务与产物的对应关系，不因等不到回显而重复提交结果未知的写操作 |

每条替代路径保留原失败证据，写清来源、改变的变量、预期可区分的结果、实际执行者及恢复条件；有证据的校验绕过继续核新增能力和实际危害，正常功能可达不算漏洞。原路径的有效负例继续成立，新入口或消费者另立case，不能拿一处成功覆盖整条链。没有新依据就转已有材料分析，真实条件缺失记pending/blocked。沿用本任务既有范围、受控对象、请求预算和证据规则，以及现有case字段；本节不新增审批流程或自动请求机制。

## 3. 少量增量记录，直接复用case

业务目的、约束和未知继续用 `business_model`；真实入口/身份继续用 `request_context`，基线/对照/结果/恢复继续用既有字段。进入深挖的case可补：

```json
{
  "investigation": {
    "stage": "request_context",
    "request_state": "unknown",
    "failure_layer": "encoding",
    "next_action": "比较实际请求信封与已保存调用点的序列化字节",
    "expected_observation": "确定发送的是对象还是被JSON序列化的字符串",
    "attempts": []
  }
}
```

`stage` 取 `request_context/baseline/boundary/consumer/impact/recovery`，只描述下一焦点，不证明前面已通过。`request_state` 为 `unknown/valid/equivalent`；`failure_layer` 为 `unknown/transport/routing/schema/encoding/signature/session/resource_format/qualification/authorization/object/consumer/terminal`，必须凭实际协议和证据定位，数字错误码不自动对应这些层。

关键尝试有 `attempt_id/changed_variable/evidence_refs/observation/result`，`result` 取 `new_evidence/no_new_evidence/unknown`。只保留会改变安排的尝试与证据引用，不把每个请求写成日报，不复制token/Cookie。准备收口时可用 `stop:{kind,reason,evidence_refs}`，kind为 `hypothesis_refuted/confirmed/blocked/not_applicable`；stop只是声明，仍要与case状态、基线、验证层、结果、必要终态一致。源代码等价证据可闭合对应静态假设，不冒充动态复现。

既有完整tested case不要求迁移新字段；缺新记录时提示相关下一步，不把填写整套模板变成测试前置。feature已声明的关键未知独立进入review，priority只用于排序，即使一个case已完成，仍不把其它未知吞掉；确认已解决的未知才标 `resolved:true` 或 `status:"resolved"`。

计划器与账本审核统一核对记录用途和验证层：`baseline/observation`可带正常行为说明，但不因此要求攻击变体，也不能承载已确认漏洞；`static`不等于`reproduced`。实际效果或业务结果明确为unknown、未知、排队中、未完成等时保持待复核，不以非空文本闭合。已有旧字段别名只在读取副本中兼容，新旧值冲突时保留原件并复核，不能靠重新生成队列把矛盾消掉。

重复case ID不会自动选第一条或最后一条，复核项保留冲突记录位置；依赖其它case作为基线/对照/证据时，已声明pending、未完成、歧义或循环的依赖不能支持当前case闭合。只读依赖检查有深度和节点预算，超限保留待核；它不读取证据正文，不把文件路径或URL声明认证为真实有效证据。

## 4. 下一步队列与执行

计划器读取时同时兼容 `business_model.unknown/unknowns`、字符串问题与question对象；明确未解决的问题不依赖high标签才能显示，priority只用于排序。两字段同题去重，不改原件；已解决问题按明确状态跳过，状态冲突保留复核。旧case没有investigation时，也按明确的请求前提、基线、异步终态和已有假设给出下一观察；不是从文字猜测已执行阶段。blocked缺next_step时可展示原recovery_condition作为待核恢复动作，不代表条件已满足。

结果含 `InvalidActionOrVersion/InvalidAction/UnsupportedOperation/MissingParameter` 等请求契约拒绝时，安全假设case另外显示结果范围复核，保留原记录与有效负例。若本case专门验证请求契约，明确记 `request_context.validation_scope:"request_contract"`；不能为了消除提示乱加此标记。没有SQL报错仅说明未取得报错型线索，不能据此判整类安全；下一步仍从真实输入、消费者与具体假设选择，不自动追加盲测或生成payload。

```powershell
node bin/research/feature-investigation-plan.mjs '<任务内账本>' --task-root '<已有任务根>' --feature-id '<当前feature_id>'
node bin/research/feature-ledger-audit.mjs '<任务内账本>' --task-root '<已有任务根>' --investigation
```

在高价值功能首次安排、关键失败或新观察后，当前会话读取队列并选择下一项能执行的取证/对照。recovery先处理已执行变更；其它队列分别为reconstruct、baseline、boundary、consumer、impact、blocked、review。high只在相应队列中优先，不把工具顺序当固定攻击脚本。使用真实MCP/schema和同任务上下文执行后，将观察写回原case，再重算下一步。

准备继续boundary/impact时，若case已有`normal_function/excluded/insufficient_impact`判定，先复核判定依据与本轮新增线索，不把旧阶段和旧动作当作继续测试的理由。连续两次明确`no_new_evidence`的这两类分支同样转review，即使仍填写着`next_action/next_step`；旧动作只作为待核建议保留。新证据打断无信息序列后再按当前材料安排。恢复、请求重建及已有任务的消费者/终态取证仍按各自缺口推进，已完整闭合的case不因该提示重开。这里是安排复核，不自动相信分类、修改账本、确认正常或排除漏洞。

计划器不发请求、不生成通用payload、不改账本、不认证引用事实；complete只表示离线计划完成，仍看未决队列和issues。有高价值未知及可执行补证时不能借“瘦壳一眼”“reports不增”跳过；无可行下一步或条件受限则记录交接后继续独立分支，不强求所有类别或把目标撞到出洞为止。

## 5. 文件与资源SSRF：格式、引用与消费阶段

图片、Office、PDF、视频或媒体清单先按 [资源场景矩阵](ssrf-resource-scenarios.md) 分流。直接URL可能先检查路径后缀，再请求资源，再检查MIME/魔数/解码；文件上传则先保证载体本身有效，并核内部引用是否被真实消费者支持。普通验证页失败可能只是格式前提不成立，正常产物只证明功能，不自动确认SSRF。

先从真实调用/源码或受控对照记录格式依据；例如图片可用 `input_requirements:{resource_type:"image",accepted_suffixes:[".png"],expected_content_type:"image/png",decoding_required:true,requirements_ref:"实际格式依据"}`。文件/清单另记 `investigation.resource_scenario` 中的 `input_mode/carrier_format/normal_baseline_ref/supported_reference_kind/reference_support_ref/consumer/trigger_ref/attribution_ref`，按实际预览、转换、查看或下载追job与产物，不给所有输入强制PNG。

本端工具可生成真实PNG/PPTX/PDF/MP4基线；PPTX内部外链和HLS须使用任务策略中的完整地址，命令与支持边界见 [夹具生成](ssrf-resource-scenarios.md#3-生成本地兼容夹具)。原PNG命令仍适用于图片场景（只在已有过程目录新增文件，不覆盖）：

```powershell
node bin/research/ssrf-resource-fixture.mjs --task-root '<已有任务根>' --output '<过程目录>/probe.png'
```

按业务投递正常基线，核真实请求和资源响应/解析，再追支持的内部引用、实际消费者与触发。当前PDF/MP4夹具只做自包含基线，旧PPT不换后缀伪装；PPTX规范外链仍需消费者支持。工具只生成本地文件，不部署服务或发送请求。自检与目标请求使用不同标记，排除研究者浏览器/客户端取资源。

**官方SSRF专用地址仍按 `ssrf-proof-target.md` 优先，完整path/query不擅改。** 格式不兼容时查官网允许的资源靶/用途/变体或记录局限。`planSsrfResourceProbe(targetPlan, requirements)` 整理直接资源URL的观察，`planSsrfConsumerScenario(targetPlan, scenario)` 整理业务输入、引用支持与消费阶段；二者均不发请求、不自动改地址、不把ready当漏洞成立。

定位先后顺序：若后缀校验在发请求前拦截，尚未证明网络能力；若已收到可归因的官方HTTP/后台记录，之后解码失败仍保留真实请求观察，不能因UI报“不是图片”否定前面的请求。DNS、HTTP、解码、官方指定响应/FLAG、实际越界及SRC接收分别记录，不把其中一层当全链成功。

## 6. 对当前几类失败的改进

- 加密API：先核请求包装/类型/签名字节与固定向量，再测同身份/对象边界；同一500反复猜action回到调用点。
- 网关员工查询/二维码：入口通道、会话资格、对象归属、查询、签发与消费各立适用case；一处401不覆盖其它通道，生成成功不代替消费结果。
- AI HTML：自己会话的DOM现象、代码清洗根因、另一账号投递与接收效果分别举证；两个相同截图不当成两项独立效果。
- 异步导出/导入：保留合法输入、提交、worker终态和结果对象权限；提交成功或错误差分不当完成。

上述是补关键未知的路径，不是每站必跑的固定清单。每轮以新增有效事实、具体假设的对照或可复核阻断推进。
