> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# JS 逆向配合接口挖掘指南

> 进站强制步骤见 `dig-scope` §4.1：**不只抽 `/api/` path**。盐、密文 id 公钥、hidden/admin 路由、写死的演示号有就进清单，没有写「无」。演示号当钥匙，不是登录框字典。

> **签名调查**：验签失败只阻断依赖它的变体，不证明无洞。先追签名者、算法、参与字节、动态值和密钥来源；浏览器可能调用服务端签名、硬件或受限凭据，不能假定密钥在 JS 或一定能本地重签。按证据选择未签字段、页面合法调用、受控签名机或静态数据流；缺条件记 blocked/recovery_condition，其它分支继续。App 路径见 `frida-hook-guide.md` / `ascgo-decompile-guide.md`。

## 使用场景

- 页面接口有加密参数，无法直接用 curl 重放
- 需要从前端 JS 发现隐藏 API 接口
- 需要了解签名/token 生成逻辑以构造任意请求
- 路由表里 hidden/admin、webpack 异步 chunk、写死演示号/测试租户

---

## 按当前缺口选择工具

读取已有请求/响应时，先核browser_capture_status并优先使用本项目capx事务；JSR/Playwright网络记录补capx缺失的报文、页面上下文或发起者。下列字段只作路由提示，调用必须以当前已暴露的工具 schema 为准；capx事务ID、JSR reqid与其它捕获编号不能互换，关联需核方法/时间/来源。只读已有证据不另造fetch或重放业务操作。

| 当前要补的证据 | 可复用的工具组合 | 关键边界 |
|---|---|---|
| 一次真实请求的输入、回包或响应头来源 | 优先读本项目capx已有事务；缺失的部分再用JSR已有网络详情或Playwright已有捕获补充 | 三种编号按来源保存，不直接互换；凭据只保留受保护证据引用，摘要不回显值 |
| 哪段 JS 发出了已捕获的请求 | `get_request_initiator(requestId=返回的reqid)` → 按栈位置读 `get_script_source` | 参数名是 `requestId`，值是 JSR 数字 `reqid`，不是原始 CDP ID。没有历史发起栈不等于没有调用者；捕获不是追溯性的 |
| 已知接口、函数或配置的实现 | `search_in_sources(query=..., urlFilter=...)` → 小段 `get_script_source`；需完整包再 `save_script_source` | 搜索只覆盖当前所选调试上下文已加载的源码；iframe 按实际所属 `select_frame`，未加载 chunk 不算已查 |
| 页面运行值或断点局部变量 | 运行页面用聚焦的 `evaluate_script`；已暂停时先读 `get_paused_info`，必要时选择 `frameIndex` 求值 | 求值可能有副作用，按当前动作审查；调用需 `confirm=true`。页面全局函数需 `mainWorld=true`；暂停帧在 step/resume 后失效 |

`confirm=true` 是工具要求的本次动作参数；已有授权覆盖的读取/调试可据上下文填写，不因此逐次再问用户。清空环境、替换文件或新业务动作仍核原有授权及范围，不能借该参数扩大操作。

以下流程是可选调查路径，按当前证据缺口组合；已有请求、源码或固定向量能回答时直接复用，不必依次导航、设断点、求值或保存整包。只有需要运行态证据时才建立本次调试状态，并处理相应收尾。

## 流程一：接口发现

### 1. 查看网络请求

先读取当前项目capx已有事务列表和相关详情；已能回答的报文不再换工具重复取得。下面JSR/Playwright例子仅补capx没有的证据或页面关联，JSR编号必须来自其自己的列表。例如：

```text
list_network_requests(resourceTypes=["xhr", "fetch"], pageSize=20, pageIdx=0)
list_network_requests(reqid=17)
```

这里的 `17` 只是示例，实际使用上一步返回的 `reqid`。需要精确 body、重复请求头、完整 Set-Cookie 或大/二进制数据时，导出对应部分到已确认任务目录：`list_network_requests(reqid=实际编号, outputFile=任务内绝对路径, outputPart="requestBody")`；其它部分为 `responseBody`、`responseHeaders`、`queryParams` 或 `all`。列表/内联预览不是完整报文。JSR 从连接后开始捕获，早先请求不自动补回；仅在相关业务动作可重复且已审查副作用/预算时重新触发。

调查 Cookie 是哪次响应设置/刷新/删除时，用 `list_network_requests(cookieName=已观察的Cookie名)`，再将返回的 `reqid` 以 `outputPart="responseHeaders"` 导出核属性。该模式查响应 Set-Cookie，不能当作请求 Cookie 检索；`document.cookie` 无法代替 HttpOnly 和完整 Cookie 属性证据。凭据留原任务受保护证据，摘要/对话只写名称、属性和脱敏引用，不回显值；不为调查而清 Cookie 或清捕获。

若已有 Playwright/capx 捕获，使用当前项目的 `browser_capture_requests` 按精确 host、method 和时间筛摘要，再用 `browser_capture_request({host,id,source,include_body:true})` 读取选中事务；`source` 必须原样携带 `instanceId/generation/id`，不能把旧的数字 ID 当成当前代际，也不要走已停用的旧网络捕获路由。正文交付受 `max_bytes` 和 `body_part` 约束，截断、流式未完成或读取失败保持未完成，不自动重发目标请求。JSR 的 `list_network_requests` 仍只用于已启用 JSR 自己的捕获上下文，两套编号不能互换。

### 2. 从源码定位接口与消费者

有真实请求且要定位发起者时，优先读 `get_request_initiator(requestId=实际reqid)` 的调用栈；已知关键词但位置未知时，用源码搜索。例如：

```text
search_in_sources(query="/api/", maxResults=30)
search_in_sources(query="signature", urlFilter="已观察的业务包URL")
get_script_source(url="已返回的源码URL", startLine=335, endLine=355)
```

`startLine` / `endLine` 是含首尾的 **1 基**行号；压缩单行包改用 **0 基** `offset` 与 `length` 读小段。URL 有多重匹配时补足限定；内联/eval 才用当前 `scriptId`，它在导航/重载/调试上下文变化后失效。源码搜索与片段不足以回答跨包数据流时，再将相关完整包通过 `save_script_source(url=已观察URL, filePath=任务内绝对路径, format=false)` 保存，用本地 `rg` 查实现。`filePath` 不写成网络工具的 `outputFile`；默认格式化的行号不能用于实时断点，需原始布局时保留 `format=false`。已有本地 JS 可直接读/检索，不必再连浏览器下载。

---

## 流程二：加密参数分析

适用于请求中有 `sign`/`_token`/`x-sign` 等加密参数。

### Step 1: XHR 断点定位与退出

先记录页面是否已暂停与现有断点，仅创建本次能区分的 URL 模式，保存该模式/断点 ID。触发自有业务动作，用 `get_paused_info()` 找设置签名的调用栈。

成功、失败、超时和中断出口都要处理本次调试状态：`remove_breakpoint(action="remove_xhr", url=本次模式, confirm=true)` 删除本次 XHR 断点；普通断点用 `remove_breakpoint(action="remove_code", breakpointId=本次ID, confirm=true)`。页面仍因本次动作暂停时，再用 `pause_or_resume(action="resume")` 恢复。移除断点不等于恢复执行，已运行时不再 resume。保留用户既有暂停/断点，不批量清空；原先已暂停的页面先区分归属，无法确认就记录交接，不擅自继续它。核无本次重复暂停后才交给 Playwright 操作，清理失败写明当前页面状态。

### Step 2: 分析调用栈

```
get_paused_info() 返回示例:
  Frame 0: setRequestHeader (XMLHttpRequest)
  Frame 1: signRequest (utils.js:342)     ← 关注这里
  Frame 2: sendApiRequest (api.js:89)
  Frame 3: onClick (page.js:234)
```

定位到 Frame 1，读取源码：

```
get_script_source(url="utils.js", startLine=335, endLine=355)
```

`utils.js` 是示例，实际复用调用栈中的完整 URL 与位置。需局部值时，用当前暂停返回的 **0 基** `frameIndex` 调用 `get_paused_info(frameIndex=...)` 或 `evaluate_script(function="() => 已观察的局部表达式", frameIndex=..., confirm=true)`；只返回本次需要的脱敏值。暂停求值始终在该调用帧，`mainWorld` 不适用；step/resume 后重新读取帧，不复用旧 ID。

### Step 3: 先保存精确输入

从一份已观察的合法请求保存字段类型、排序、编码/转义、参与/排除字段、原始 body 字节、timestamp/nonce、参与拼接的精确字节与对应摘要。只记录打码凭据的引用。哈希相同只证明相同输入与算法，业务身份与副作用仍需另核。

### Step 4: 页面调用或固定向量复现

已有合法页面函数可以直接调用时，先给它同一组固定输入，与原请求比对；函数调用可能写业务或请求后端签名，先核调用链。跨语言先比参与字节再比摘要，禁止 Python 默认 `str`/JSON 格式与 JS 隐式转换混用，也不另生成时间戳和 nonce 去比较旧摘要。

运行页面的 `evaluate_script` 默认隔离世界；访问已观察的页面全局签名函数时明确 `mainWorld=true`，调用传 `confirm=true`。异步函数用 `function="async () => { ...; return await 已观察的函数(固定输入); }"` 返回实际结果，不把 Promise/页面回显当成功。保留当前合法身份、页面初始化、签发依赖和精确输入，不为了离线复现造密钥或删动态字段。只需读源码/抓包证据时用前述窄工具，不执行该函数；页面调用依赖服务端时沿真实上下文核验，不强行改为离线签名。

可执行示例：[Python](../../../../native-tools.md) / [JavaScript](../../../../native-tools.md)。它们只示范已明确观察为“ASCII 键排序 + JS 标量/数组 String + secret”的格式，以及“timestamp + nonce + exact body text”的 HMAC 格式，**不是目标默认规范**。浮点、嵌套对象、URL 编码或其它格式须按实际请求实现；示例对未支持格式明确报错。

固定示例：`{"ids":[1,2],"isVip":false}` → `ids=1,2&isVip=false`。HMAC 传入观察到的原始 body、timestamp 与 nonce，并返回可发送的字段组与 `preimage_hex`，不会暗中换动态值。

### Step 5: 变体与交接

固定向量字节/摘要一致后，再按已证实的签发能力生成合法业务变体，核输入消费和结果；签名服务拒绝/不可调用只阻断相关动态 case。记录 source→签名者→请求→服务端消费与恢复，不把“能重签”当授权漏洞结论。

## 流程三：隐藏接口发现

按实际线索检索 `baseURL`、已见路由/接口文本或 chunk 注册；`search_in_sources` 定位后读相关片段，确需跨包检索再按 §流程一保存完整源码到任务目录。已具备本地源码时可用 `rg -n 'baseURL|BASE_API|/api/|hidden|admin' <已确认的本地JS目录>` 提取候选并追调用者/字段结构，不把关键词命中当可调用接口。

未加载的异步 chunk 可从已捕获脚本请求、当前 `list_scripts` 或已保存的构建清单补来源；需要正常触发页面加载时核业务动作及副作用，不通过循环 fetch/curl 把所有猜测路径下载一遍。缺少特定 chunk 只限定该分支的源码覆盖，不据此宣称功能不存在。请求签名、加密或认证信息跟随实际调用点补齐。

---

## 流程四：API 参数枚举

发现路径后先从请求详情/源码/schema 确定真实 method、headers、body、参数及对象归属，再按当前假设选工具；不把路径都改成 GET 或编造 Bearer 会话。已有正常请求可交 `apitest` 的 `httpRaw` 做精确单次对照，需在一个调用内重签→请求→解密等依赖逻辑时用 `executeWorkflow(code, context, sessionId)`；它使用自身 `http()` 等 helper，不直接调用其他 MCP 工具。跨工具数据依赖由当前会话串联，相互独立的 apitest 调用才适合 `batchExecuteTools`。

单参数变体用 `fuzzApiEndpoints` 的真实 `endpoints[].request` 及明确 `bodyPath` / `params` 等位置；目录候选才用 `probeEndpoints(paths=...)`，候选由本站证据产生。复用原请求身份、Content-Type 和 body，签名失效先恢复合法上下文。按实际业务效果审查重复请求、受控对象、预算与恢复要求，遵循本项目 `dig-scope` §4.2 和 `research-evidence`；未执行、截断、超时未知和业务拒绝分别记录，不自动重放。保留正常/变体原证据，可用 `diffResponses` 辅助找差异，HTTP 200、条数变化、能重签和工具外层 success 均不能代替权限边界与实际危害验证。
