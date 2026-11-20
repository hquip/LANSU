> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 云 IDE / Codex 系 AI 编程平台：认证、RPC 执行与隔离边界

> 类型：认证缺陷、RPC 授权与容器/集群凭据边界；各段按证据独立定性  
> 写不写只认 `vuln-report-format.md`。短表指针用标题搜。

---

## Codex 系编程台 RPC（短表有指针）

认：公网编程台有 `/tenant-api/login` + `/codex-api/rpc`（或同类租户登录 + Codex RPC）。不是对话口 bash 工具（那枪见 `agent-tool-exec-test.md`），也不是 VS Code 无登录墙读 environ（那枪见 `path-traversal-lfi-test.md`）。

研究当前站的登录会话、`meta/methods`、`command/exec` 与 `fs/*` 的调用者/工作区绑定。历史路径和默认配置仅是定位线索；先核实际版本、请求结构与预期权限。认到只处理当前站相关分支，禁止据此开新种子 FOFA。

算成：匿名或当前低权身份实际执行了本不允许的代码/命令，或跨到另一个自有测试用户/租户或平台管理边界，并有正常/变体对照和消费者证据。认证缺陷、越权读文件和执行缺陷分别记录，不要求凑齐整条链。

不能单独定性：自有合法沙箱中 `uid=0`、Pod 名、实例持久性、SA/模型凭据文件存在、RPC 方法列表或模型口头输出。临时实例也可能有真实跨租户问题，持久实例也可能正确隔离。只登录时按已证实的认证影响收口，RPC 若有依据则独立推进。

---

## 1. 模式画像（按功能与证据建立候选）

| 特征 | 示例 |
|------|------|
| 域名/产品 | AI 编程助手、playbook、Codex 系控制台（不钉某一家） |
| 路径 | `/tenant-api/login`、`/codex-api/rpc`、`/tenant-api/*` |
| 框架痕迹 | OpenAI Codex、`@openai/codex`、thread/model RPC |
| 环境 | dev / pre / fat / gray / sandbox；环境标签不证明隔离强弱，也不扩展目标范围 |
| 默认账密 | 这形态控制台的裸默认口（`admin/admin` 一类），**不是**每站登录框字典 |

**一句话链路：**

```
登录/会话来源 → RPC 授权与工作区/租户绑定
  → 执行消费者、身份与允许能力 → 正常/应拒绝对照
  → 已证明的跨用户/租户/平台边界及影响
  → 凭据/集群仅在已有数据流证据时独立分析权限，未验证升级保留为条件
```

---

## 2. 最小探测矩阵（选取当前证据支持的分支）

### 2.1 指纹

```bash
# 登录面
curl -sk -o /dev/null -w "%{http_code}" -X POST "https://HOST/tenant-api/login" \
  -H "Content-Type: application/json" -d '{"username":"x","password":"y"}'

# RPC 面（无 Cookie 时也要看错误形态：401 vs method not found vs 直通）
curl -sk -X POST "https://HOST/codex-api/rpc" \
  -H "Content-Type: application/json" \
  -d '{"method":"meta/methods","params":{}}'
```

存活信号：
- 登录返回 JSON（userId / session / 密码错误）而非整站 405 HTML
- RPC 返回 JSON-RPC 形态 / methods 列表 / 未登录明确错误
- 前端标题含 codex / playbook / 编程台

### 2.2 弱口令（登录）

仅在当前站产品/部署资料支持默认配置假设时，按 `dig-scope` §4.1.1 做有限对照；不因页面写 Codex 就套默认账号或批量字典。历史请求结构示例：

```bash
curl -sk -X POST "https://HOST/tenant-api/login" \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin"}' -D -
```

`admin/admin`、`admin/123456` 是历史配置示例，不是产品通用默认值。用户名或邀请码字段先核公开性、用途及允许注册范围；拿到会话后确认实际角色，不由变量名推定管理员。没有入口或当前假设证伪就停，不磨验证码。

会话签发由 `Set-Cookie` 或相应 body 识别；还需身份查询和权限对照，Cookie 出现或返回 `admin` 字样不独立证明认证绕过。

### 2.3 执行 / 文件 / 元方法（按实际身份与工作区对照）

以下是历史 RPC 请求形态，实际 method/schema 从当前前端或受控实现核实。先记录身份 A 在工作区 A 的正常能力；需要验证隔离时，用另一个自有身份 B 和预置 canary 对照。不要将产品本就允许的终端/文件功能当漏洞。

```bash
# 方法枚举
curl -sk -X POST "https://HOST/codex-api/rpc" \
  -H "Content-Type: application/json" \
  -b "tenant_session=SESSION" \
  -d '{"method":"meta/methods","params":{}}'

# 执行身份观察（输出只证明当前消费者身份，还需工作区与授权边界）
curl -sk -X POST "https://HOST/codex-api/rpc" \
  -H "Content-Type: application/json" \
  -b "tenant_session=SESSION" \
  -d '{"method":"command/exec","params":{"command":["id"]}}'

# 文件授权对照：路径由自有测试工作区中的预置非敏感 canary 提供
-d '{"method":"fs/readFile","params":{"path":"CONTROLLED_WORKSPACE/canary.txt"}}'
```

`env`、模型 Key 和 ServiceAccount 挂载属于凭据分支线索：优先从授权配置/源码确认归属、受众、有效权限与暴露路径，不默认打印整个环境或读取真实 token。需要动态证明时使用受控 canary/测试凭据，并按已验证范围定性。

**能力清单（方法存在不证明调用成功或越权）：**

| method | 含义 |
|--------|------|
| `command/exec` | 命令入口；实际命令范围、执行身份和工作区需核实 |
| `fs/readFile` / `fs/writeFile` / `fs/remove` / `fs/readDirectory` | 文件系统 |
| `meta/methods` | 能力面枚举 |
| `thread/start` / `model/list` | AI 会话与模型能力；列模型不等于实际消耗额度 |
| git 相关 RPC | 代码仓读写 |

---

## 3. 危害证明怎么写才硬（SRC）

优先证据顺序：

1. **调用者与正常基线**：匿名/普通用户/管理角色分别允许访问哪个工作区、执行什么动作。
2. **输入与消费者**：实际 RPC method、关键参数、执行结果或 trace，以及请求与异步结果的关联。
3. **越界对照**：A/B 自有工作区的唯一 canary、应拒绝动作与实际结果；区分跨工作区、跨租户及平台管理边界。
4. **执行环境**：`uid`、容器/宿主与工作区映射有独立配置或运行时依据。`uid=0` 不自动证明宿主 root，hostname 不证明租户归属或持久性。
5. **凭据影响（适用时）**：凭据主体、允许资源/动作与预期读取者；存在或可读不能直接推出集群管理、额度滥用或平台接管。
6. **影响与恢复**：只写已证实的效果，附条件的提权/横向单列；保存本次测试对象、终态与清理证据。

**边界写清：**
- 是否公网未授权 / 仅弱口令
- root 属于哪个容器/命名空间；哪一条身份、租户或平台边界被实际越过
- Key 的已验证资源/动作权限；未验证消耗额度不写成既成事实
- DEV vs 生产：标明实际环境、版本和部署依据；相同框架/路径不证明生产同样受影响

**分别收口：** 合法自有沙箱执行可作为正常基线；认证缺陷不因未找到 RPC 而被抹去；真实越权执行不因实例临时或没有凭据而被否定。缺工作区归属、触发或受控对象时，只阻断依赖这些条件的分支。

---

## 4. 资产怎么找

**只打当前站。** 认到 `/tenant-api/login`、`/codex-api/rpc` 就在本 host 打 §2，禁止认到就新开种子、FOFA 全网同皮（hunt-iter 开场；`dig-scope` 一种子闭环）。优质根域只回灌，本种子剩余活面挖完才搜。

下面语句**仅当本任务本种子已经是 Codex / 编程台这条**时，用来翻本种子结果，不是认到同框架就另开工厂：

```
body="/codex-api/rpc" || body="/tenant-api/login"
body="codex-api" && body="tenant"
body="@openai/codex" || body="command/exec"
```

当前站 JS 里的 `tenant-api`、`codex-api`、RPC method、邀请码，跟本站清单，不拿去开新种子。

---

## 5. 同构变体（不要只会 admin/admin）

1. **零认证 RPC**：分别核元方法公开性与执行方法鉴权；正常匿名体验功能还需验证其隔离边界
2. **注册接口 + 固定邀请码**：前端/授权配置中的 `TENANT_INVITE_CODE`，核其是否本来允许公开注册及能取得的实际角色
3. **JWT 弱密钥 / 算法 none**：`tenant_session` 伪造 admin
4. **WebSocket / 另一网关**：同源 Codex 走 WS 推命令
5. **同种子 sibling**：仅依据在册资产与新证据选择相关差分，不从名称猜生产受影响。禁止为此开新种子 FOFA
6. **多租户隔离**：普通用户执行本租户允许的命令是基线；跨到另一自有租户或被限制的平台功能才建立对应越权假设

---

## 6. 操作纪律

- 命令/文件证明选最小可区分的身份观察或自有 canary；禁止破坏性写、挖矿、扫内网爆破
- 证据保留必要元数据与脱敏结果，不将真实凭据值作为默认采集物或扩大权限的前置
- 认证、文件、执行、凭据与集群是独立分支；已证明影响后停止扩大效果，不为完整链强取凭据
- 缺条件记录 `coverage_status`、原因和恢复条件；有依据且可独立推进的分支继续

---

## 7. 对照骨架（无实站）

| 项 | 值 |
|----|-----|
| 登录 | `POST /tenant-api/login` 裸默认口 → `tenant_session` |
| 执行观察 | `POST /codex-api/rpc` `command/exec` → 身份/固定结果；消费者与授权另核 |
| 环境 | 自有工作区、租户、worker 与容器/宿主映射 |
| 边界证据 | 正常/应拒绝对照、A/B canary、实际执行身份与允许权限 |
| 写不写 | 只认 `vuln-report-format.md`，按已证实的认证/文件/执行影响；DEV 是否收录看 SRC 口径 |

复现骨架（HOST / SESSION 换成当前站实值）：

```http
POST /tenant-api/login HTTP/1.1
Host: HOST
Content-Type: application/json

{"username":"admin","password":"admin"}
```

```http
POST /codex-api/rpc HTTP/1.1
Host: HOST
Content-Type: application/json
Cookie: tenant_session=SESSION

{"method":"command/exec","params":{"command":["id"]}}
```

---

## 8. 一句话

**当前站沿登录/会话→RPC 消费者→工作区与租户权限核对真实边界；方法名、root、实例持久性和凭据存在都只提供上下文，漏洞与影响由具体越界证据决定。**
