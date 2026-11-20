> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# SRC SSRF验证地址：先查官网，再选目标

适用于所有SRC任务的SSRF动态验证。先由当前研究会话主动查目标SRC官网的规则、SSRF测试说明、公告和提交要求，找到明确用于SSRF的官方专用完整URL时先使用它；无官方专用靶时，有查证依据才使用其它可控地址作为主验证靶。当前任务授权范围内，用户自建 DNSLog 可用于另行记录的无回显/异步补充观察，见下方“自建 DNSLog 补充观察”；保留官方验证与审核证据的独立性。不能让用户逐个提供地址，也不能把第三方文章、历史缓存或“搜索没结果”当作官网已查证。

## 1. 查证与保存

先复用当前任务 `资产/SRC情报.md` 中同一SRC的来源和地址，再核适用范围、用途、时间及规则是否有更新。材料缺失或已失效时，定位真正的SRC官网并读取实际规则/公告；搜索引擎只帮助定位官方页。页面要求登录时使用当前已有SRC会话或正常登录路径，按实际可用浏览器工具取正文；只看到登录页、403、摘要或空页不算读过规则。

把查询结果及证据落在任务 `资产/SRC情报.md`，结构化选靶记录放 `资产/ssrf-policy.json`，不是框架根或跨平台全局字典。保留SRC稳定标签、实际查看的官方页URL、查询时间、规则摘录/存档引用、完整验证URL、适用用途、method/path/query/header/标记格式、预期响应/FLAG、频率与观察窗口。按规则需要时记录通过何种官方后台核验；不能把普通官网首页或通用DNSLog自动当作SSRF专用靶。

查询状态必须区分：

| `official_check.status` | 依据与下一步 |
|---|---|
| `not_checked` | 尚未查证，先主动查SRC官网，不能发默认127/元数据探针充覆盖 |
| `found` | 已读相关官方资料并找到SSRF专用地址；优先按原要求验证，可另记自建 DNSLog 补充观察，不以它冒充官方首探 |
| `confirmed_absent` | 已读相关官方资料，保存查过的页面与未指定依据；可选择有控制/观测依据的其它验证地址 |
| `unresolved` | 登录、页面访问、规则冲突、用途或地址有效性尚不清楚；记录恢复条件，只暂缓依赖该地址的动态分支，继续已有静态/业务分析 |
| `unreachable` | 已知该 SRC 指定了 SSRF 验证（或官方靶/规则页确实存在），但**本机网络到不了**官方页/靶，有实际连接失败证据。不是"没查"——必须记 `checked_at`、尝试访问的 `official_pages`、失败证据 `evidence_refs` 和 `reason`。此状态下自建 DNSLog 可作该无回显分支的**主验证**推进（见下方出口），不被网络缺口无限冻结 |

打不开官网、没登录、只搜不到、没有旧情报记录，均不是 `confirmed_absent`。官方靶当前不可达也不证明官网未指定；核规则或记该分支受限，不能悄悄换成localhost。既有明确用户提供的当前官方资料可作为来源复用，无须再向用户逐个平台询问。

### 官方靶网络不可达的出口（避免整条 SSRF 分支被无限冻结）

当确属"该 SRC 有 SSRF 政策，但本机访问不到官方页/靶"（典型：`security.tencent.com` 这类页面本网络超时/DNS 失败），不要长期停在 `unresolved` 把整条 SSRF 分支冻死。按下面走：

1. 记 `official_check.status = "unreachable"`，并**如实留下尝试证据**：`checked_at`、尝试访问的 `official_pages`（那个到不了的 URL）、失败证据 `evidence_refs`（实际连接超时/DNS 失败的记录）、`reason`。这几项缺一不可——"unreachable" 只给真正试过的人。
2. 配好自建 DNSLog 的 `supplemental_targets`（含 `control_ref` 本任务授权依据）。此时它**升为该无回显分支的主验证**，`ssrf-target-plan.mjs` 返回 `ready` 且 `role=primary_pending_official`、`issues` 含 `official_target_unreachable_pending_verification`。
3. DNSLog 记录只支持实际观察层级：DNS、连接、HTTP 或响应分别留证，再核当前输入/任务、真正请求者及预期边界。它不是自动确认或所谓“法定证据”；正常抓取、研究者自检和扫描器访问不能算漏洞。盲 SSRF 不要求业务回显；若归因和非预期请求能力已有充分证据，可按已证范围定性，但不能从 DNS-only 推出 HTTP 完成、内网访问或 RCE。报告与账本注明官方设施未使用及待补证据，SRC 接收按实际反馈。
4. 红线不变：仍禁止 `127.0.0.1/localhost/::1`、私网、云元数据充当目标；`not_checked`（根本没查）不能借此出口，必须先真正尝试。网络恢复后补官方靶验证。

本机连不到设施，不代表目标服务端也连不到；区分本机规则查询、目标发起请求及验证平台日志三处观测。该出口不扩大目标/动作授权，也不覆盖已经获知的官方限制；缺实际授权依据或规则冲突仍保留受影响分支待核。

<a id="validation-path"></a>

### 官方验证目标与到达方式分开

官方专用地址回答“用哪个设施证明效果”，不能推出“业务入口一定直接接受这个URL”，也不意味着必须先有绕过才能构成SSRF。有的入口能直接访问官方靶；有的先执行域名/协议/格式校验，需要定位校验与实际消费者的差异；另有入口只在文件子引用、保存后或异步阶段请求。按 [直接验证与绕过分支](../skills/skill/知识库/ssrf-validation.md#bypass-decision) 选择当前有依据的路线。

保留官方给出的完整验证地址、方法和标记要求，不等于禁止研究业务输入的编码/包装、重定向或不同消费阶段。原始提交值放在case的变体请求证据中；设施完整URL、预期链和实际观察分别保留。重定向仍按本规则记录初始完整redirect_url及各跳/最终目的地；不能把本机URL解析结果、预期Location或仅第一跳日志当作最终官方靶已到达。

直接提交被拒，只说明当前输入在某一层被阻断。先恢复正常允许基线，再区分路由/身份、业务格式、URL检查、DNS/TLS、出口限制、跟跳和worker触发；有代码、正常流量或可区分对照支持时，继续相应解析/重定向/子资源假设，不反复改写同一拒绝输入，也不据一次拒绝结束整类研究。

选靶检查器只核已记录URL，不执行目标解析器、不跟跳或解析DNS；它不能认证歧义输入的实际去向。未知目的地保持待核，先用隔离夹具或真实消费者证据查清，不绕过本地检查把未记录地址当作已核。所有实际初始、后续和最终端点仍须有本任务范围/控制依据；补充观察不替代官方查证。

## 2. 选靶记录与离线校验

最小结构（URL/引用处须用实际材料填写，示例不是可发出的探针）：

```json
{
  "policy_version": 1,
  "src_id": "当前SRC稳定标签",
  "official_check": {
    "status": "not_checked",
    "checked_at": "",
    "official_pages": [],
    "evidence_refs": [],
    "official_targets": [],
    "reason": ""
  }
}
```

`found` 的 `official_targets` 使用 `{url, purpose:"ssrf", method, requirements_ref}`；保留官网给出的完整URL和要求，不能只拿host再猜路径，也不能自动追加随机参数/重定向或把专用FLAG靶改成普通带外域。`confirmed_absent` 的 `fallback_target` 使用 `{url, control_ref, method}`，记录可控接收端/日志依据。无可用接收端保留blocked，不自动注册域名、部署服务或扫描内网。 官方设施的协议/资源格式与当前消费者不兼容时记录该实验限制，不能把HTTP地址硬改成JDBC/非HTTP目标，也不能因此宣称官网未指定；其它已有静态和业务分支继续。

选探针前执行本端离线计划，验证已有请求时同时传实际目的地：

```powershell
node bin/research/ssrf-target-plan.mjs --task-root '<已有任务根>' --policy '资产/ssrf-policy.json' --src-id '<当前SRC标签>'
node bin/research/ssrf-target-plan.mjs --task-root '<已有任务根>' --policy '资产/ssrf-policy.json' --src-id '<当前SRC标签>' --actual-target '<实际SSRF目的地完整URL>' --actual-method GET
```

该工具不查网、不发请求、不改策略文件；官网阅读与来源真实性由当前会话举证。它只核来源字段、SRC对应关系、选靶顺序及实际地址是否偏离记录。`ready` 仅表示计划资料足以选靶，不表示请求已执行或漏洞成立。不能为了过检查把未查状态手写成已查证。

`--actual-method` 是消费者请求验证目的地的方法，不是用户提交导入/预览业务的入口方法；按实际 trace/接收端记录填写。同一 URL 的 GET 与 POST 不可互相代替；方法不符返回 blocked，旧记录缺方法只提示 `actual_target_method_not_recorded`，不伪称已核方法。URL fragment（# 后内容）不发给 HTTP 服务端；保留官方原始记录，但不把片段差异当作请求 path/query 差异。

### 自建 DNSLog 补充观察

用户已配置自建平台 `https://codexmercury.com/profile`，API 与本机凭据使用 [ssrf-dnslog 技能](../skills/ssrf-dnslog/SKILL.md)。管理页面和 API Key 不属于回连目标；从平台成功响应确认实际分配域名，为 case/阶段使用独立关联标记。用户提供的平台 API 文档也不等于某个 SRC 的官方专用验证地址。

`found` 时可在策略顶层补充以下结构；示例 URL 须替换成平台真实分配且支持的完整回连 URL：

```json
{
  "supplemental_targets": [
    {
      "url": "https://case01.logs.controlled.example.org/probe/case01",
      "purpose": "blind_ssrf",
      "method": "GET",
      "control_ref": "证据/dnslog分配域名与本任务授权.md"
    }
  ]
}
```

`control_ref` 保存本任务的平台归属、域名分配和当前授权依据，不含密钥。默认计划仍选择首个官方靶；显式 `--actual-target '<补充观察完整URL>'` 时，精确匹配已记录的补充地址并返回 `kind=self_controlled`、`role=supplemental`，不升级为 official。它同样可在 `confirmed_absent` 时使用；`not_checked/unresolved` 不被补充记录改成已查证。私网/元数据地址、无控制依据、跨 SRC 或未记录的 URL 不被该补充路径接受。

保留官方地址的 path/query/method；补充观察使用独立目的地与证据。读取现有 DNSLog 日志不要求重发业务请求；`received`、DNS/HTTP 协议、请求者归因与实际越界分别记录。

无回显重定向观察可用 [DNSLog的302链](../skills/ssrf-dnslog/references/redirect-302.md) 生成1至3跳链接，再用返回check_path核每跳HTTP状态和Location。supplemental_targets记录实际初始redirect_url，另保存预期/实际跳转及最终地址依据；当前离线检查器不跟链，只校验初始URL，ready不代表每跳/最终目的地已核。生成与API查询不投递业务目标；自检独立标记，不冒充目标跟跳或官方验证。

正式SRC验证不默认使用 `127.0.0.1/localhost/::1`、私网IP、云元数据或gopher目的地；这些不能替代官方专用地址。只有官方资料明确指定相应目标时才保留该特定例外及证据。离线夹具/本机工具后端里的127属于本地工程测试，不是提交SRC的SSRF证据，不应为此修改代理、数据库或浏览器配置。

## 3. 验证与交接

图片、Office、PDF、视频、清单与渲染输入先按 [资源场景](ssrf-resource-scenarios.md) 核真实格式、实际支持的内部引用、消费者/触发与产物。直接资源URL的后缀/MIME/字节/解码，与上传载体的后缀及内部目的地分别取证；正常基线可用产品允许的自有资源，正式验证仍先按官方要求，完整URL不擅自附后缀或改query。文件内 `ssrf_validation.actual_target` 是真实被引用的目的地，不是载体/产物URL。格式不兼容时查官方适用设施/允许变体或记局限；请求已到达官方设施而后续解码失败时保留网络观察，解码与越界/审核分开。

正常业务基线、官方地址变体和消费者触发分开记录。对导入、预览、子资源、保存后执行、异步worker等实际入口，按官方要求和真实请求包装投递；保留关联标记、时间、method、实际目标、回包/官方日志与job/trace。自检用独立标记，避免研究者直接打开验证链接污染目标记录。

官方SSRF专用地址的指定响应/FLAG与普通DNS/HTTP回连分开记录，归因到真实请求者；正常外联不自动算漏洞。使用了官方地址不自动等于SRC已接受，审核状态仍按实际提交/反馈记录。没有回连可能是缺触发、缓存、出网或观测问题，不能直接判无SSRF；不为补证明再探未知内网或读云凭据。

动态SRC case 标记 `weakness_type:"SSRF"`，在 `ssrf_validation` 保存 `{src_id, policy_ref, actual_target, actual_method}`，沿用原case的基线/变体、业务结果、消费者与证据引用；`policy_ref` 为任务内策略JSON。静态根因及 `local_harness` 单独记录验证层，不伪造官方动态证据。账本检查可发现缺策略、未查证、实际地址/方法不符及官方待验证限制，仍不替研究者认证官网内容或漏洞真假。

收尾写清：官网查询状态/来源、选中的验证地址和用途、实际投递及观察、尚未完成的触发/归因/边界/SRC审核证据。完整pending/blocked保留恢复条件，不凭IP关键词、请求数或旧must-hit标记当作已验证。
