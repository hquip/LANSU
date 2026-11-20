> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# assetx 资产测绘对接指南（X 平台 AI 只读接口）

> assetx 里的资产是**你自己收集/授权导入**的自建测绘库；据此挖洞时，攻击动作仍只在授权 scope 内（见 `rules` 的 security-research-context / dig-scope-workflow）。本篇讲「获取资产」环节怎么用 assetx 选目标、扩面、找攻击点，读到的资产/路径/JS 原样进报告，不臆造。

assetx = 自建的 **X · 通用资产测绘平台**（公网入口 `https://x.bai.edu.kg`）。它把各采集器（Ghost / fofa 导入等）收来的资产**规范化、跨来源去重、按自然身份聚合**，并归档 URL 路径、开放服务、技术栈、DNS/证书事实、关键 JavaScript 和字段变化。Claude 通过 `assetx_*` 工具走平台的 **AI 只读接口**（`GET /api/ai/v1/*`，`xai_` token，限速 300/min）直接查这个库——**一开即用，无需自己爬**。

## 何时用 assetx（和 fofa / playwright / js-reverse / capx / web_fetch 的分工）

| 需求 | 用谁 |
|------|------|
| 查**我自己库里已收集**的资产、跨来源去重后的标准化清单、厂商/根域归属 | **assetx**（`assetx_assets` / `assetx_overview` / `assetx_scopes`） |
| 公网**全网测绘**、找库里还没有的新资产 | **fofa**（`fofa_*`，见 `fofa` MCP）——查到的再回流进 assetx |
| 已收集资产的 **URL 路径 / 隐藏接口 / 关键 JS / 历史变化**（情报层） | **assetx**（`assetx_paths` / `assetx_javascript` / `assetx_changes` / `assetx_asset`） |
| 扒某个 JS 里的签名/加密/隐藏接口生成逻辑 | assetx 定位关键 JS → **js-reverse**（见 `js-reverse-guide.md`） |
| 点按页面、跑多步 UI、页面截图 | **playwright**（见 `playwright-browser-mcp.md`） |
| 抓 / 解密 / 改包重放某资产的真实流量 | **capx**（见 `capx-capture-guide.md`） |
| 纯静态拉个公开 URL | 内置 `web_fetch` |

典型闭环：**assetx 选定高危资产 + 扒出它的路径/关键 JS → js-reverse 扒加密参数 → capx 抓包改包重放验证 → playwright 截证 → 报文/截图进报告**。fofa 负责把 assetx 库里还没有的新资产找出来补进去。

## 快速上手

```
1. assetx_me                          # 先确认 token 有效、拿到的权限 scope（决定哪些工具能用）
2. assetx_overview                    # 库全貌：资产/厂商/根域/任务总数、风险分布、high_risk 数、来源 Top20
3. assetx_scopes                      # 有哪些根域（= 挖洞边界），各根域资产数
```

`assetx_me` 返回的 `token.scopes` 决定能力边界：
- `assets:read` → `assetx_assets` / `assetx_asset`
- `metadata:read` → `assetx_overview` / `assetx_vendors` / `assetx_scopes` / `assetx_tasks`
- `intelligence:read` → `assetx_paths` / `assetx_javascript` / `assetx_changes`，以及 `assetx_asset` 附带的 intelligence 块
- `assets:raw`（管理员单独授予）→ 各工具 `include_raw=true` 才能拿 raw/extra 原始样本；普通 token 传了会 403

## 核心：检索资产（assetx_assets）

分页返回 `{items,total,page,size,has_more}`，每条含 host/domain/ip/port/url/title/status_code/server/frameworks/risk/tags/source/vendor_name/scope_domain/first_seen/last_seen。

**高级搜索语法 `q`**：`field:value` 或 `field:"含空格值"`，多条件默认 AND，可用 `OR` 分组；裸词模糊匹配 host/url/title/domain/ip。
- 模糊字段：`title host domain ip url source server org icp cname asn country city`
- 精确枚举：`type`（web/domain/subdomain/ip/port/service/cert/company/email/leak/other）、`risk`（critical/high/medium/low/info）
- 数字：`status`|`code`（HTTP 码）、`port`
- 其它：`tag`|`tags`、`framework`|`fw`

也可用独立参数（与 `q` 叠加）：`source type risk risks(逗号分隔) vendor_id scope_id task_id status(HTTP码) sort dir updated_after include_raw page size`（单页最多 200）。

选目标常用示例：
```
assetx_assets  risks="critical,high"  type="web"  sort="risk"        # 先看高危 Web 面
assetx_assets  q='title:"后台" OR title:"admin" OR url:admin'         # 管理后台
assetx_assets  q='framework:spring status:200'  size=100             # 特定技术栈且存活
assetx_assets  scope_id=<某根域>  status=200                          # 收敛到某根域的存活资产
assetx_assets  updated_after="2026-08-01T00:00:00Z"  sort="first_seen"  # 近期新增资产
```

## 深挖单个资产（assetx_asset）

`assetx_asset id=<资产ID>` → 资产本体 + 各来源(sources，含首/末次观测、次数) + 同 host/domain/ip 的关联资产(related)。token 有 `intelligence:read` 时附带 `intelligence`：
- `paths`：该资产的 URL 路径 / query / 状态码 / 风险
- `javascript`：关键 JS（is_key/key_score/reasons/sourcemap/endpoint_count）
- `facts`：开放服务、DNS、证书等结构化事实
- `changes`：字段变化史

选定目标资产后用它一屏看全攻击面。

## 情报层（跨资产）

- `assetx_paths q="upload" | q="swagger" | q="api" | host=<host>` —— 全库找敏感/隐藏路径。
- `assetx_javascript key_only=true` —— 只看关键 JS（默认）；`key_only=false` 扒全部。拿到目标 JS 的 url 后转 **js-reverse** 断点扒逻辑。
- `assetx_changes asset_id=<id> | field="status_code" | field="port"` —— 盯资产变动（新开端口、换 Server、证书更替）常引出新入口。

## 忘了工具名 / 要传特殊参数

用通用兜底 `assetx_api {path, query}`（只读 GET），例：
```
assetx_api  path="/api/ai/v1/assets"   query={risk:"high", size:20}
assetx_api  path="assets/123"                                   # 相对写法自动补 /api/ai/v1 前缀
```
每个端点都有一一对应的 `assetx_*`，忘了叫什么就走 `assetx_api`。

## 闸门与红线

- **纯只读**：AI 接口只有 GET，不能改库、不能发起采集。要新增资产走采集器 ingest，不在本 MCP 范围。
- **token**：`xai_` 只读 token，与登录 JWT、采集端 `ax_` token 完全隔离；配在 `mcp-servers/assetx_MCP/.env`（推荐，不进 config）或 config 的 `[mcp_servers.assetx.env]`。停用/过期/撤销即时失效。
- **401** = token 无效/缺失；**403** = 缺该端点 scope（或普通 token 传了 `include_raw`）；**429** = 触发 300/min 限速。
- **红线**：assetx 是资产**来源**，据此挖洞的攻击动作（改包/越权/爆破等）仍受 `vuln-report-format.md` 与 rules 的授权闸约束，只在授权范围内做。
