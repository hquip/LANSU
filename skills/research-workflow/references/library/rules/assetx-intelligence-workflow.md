> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# assetx 目录、JS 与接口情报的持续使用

assetx 是当前研究目标的已有材料来源，包括资产详情、URL 路径与参数、JS 索引及变化。目标已在库中时，优先复用这些情报推进当前功能分析；获取域名或资产列表只完成定位，不作为深挖完成。持续把新材料接入已有任务，避免积压已收目录和 JS 却反复搜新域名。

## 定位与获取

确认当前任务根、授权范围和正在研究的 host/URL，按实际暴露的工具 schema 查询。首次接入或权限变化时用 `assetx_me` 核对 `assets:read`、`intelligence:read` 等，已确认且未变化的不重复检查。平台 vendor/scope/related 是库内归类与关联，具体资产仍按任务范围核对。保持当前种子/业务面闭环。

| 需要的材料 | 当前工具及处理 |
|---|---|
| 目标及来源 | `assetx_assets` 查当前目标，保留数字 ID、完整 URL、来源和观察时间；`assetx_asset(id)` 看实际详情、关联及有权限时的 intelligence。详情中的情报可能是局部列表。 |
| 目录、路径和参数 | `assetx_paths(host=精确host)` 或已核对的 `asset_id` 获取路径、query_string、采集状态等。完整目录材料未取得时，不只凭 admin/upload 等关键词查询就宣称已分析本站。`q` 是 path/url 模糊搜索，不是 assets 高级语法。 |
| JS 索引与业务代码 | 有关键索引时优先分析；补查 `assetx_javascript(key_only=false)` 的当前范围索引，避免未标关键的业务 bundle/chunk 漏掉。有完整全量索引时直接排序分析，不重复取关键筛选。 |
| 续跑与变化 | 用当前 asset ID 的 `assetx_changes`、已有 hash/时间及 `updated_after` 查差量。changes 只用 schema 支持的 asset_id/field/time/page/size，不猜 host/q。变化可重开受影响分支，已验证且未变化的 case 保留。 |

未完成的分页保留下一页和当前过滤。按实际 items/total/page/size/has_more 等返回核对完成情况；第一页、有限详情列表和 `key_only=true` 不代表全部材料。增量、source、关键词筛选只代表对应查询。优质条目先分析，取页和独立的页面/接口验证可并行，不等待所有 JS 才开始验证。资产评分与采集 HTTP 状态保留为来源线索，目标当前正常行为另行观察。

## 从情报推进到验证

1. **路径与参数**：结合用途、参数名、页面和调用来源，识别功能、对象、角色、操作类型与状态。导入/导出、下载、上传、预览、分享、管理与回调等线索追到实际功能。目录 API 的 GET 与目标业务接口方法不同；记录缺 method/body 时先补真实请求或实现证据。
2. **JS 与构造**：核对返回是否含实际代码、接口片段或可用 sourcemap。只有 URL/hash/is_key/接口数时仍是索引；优先读取本任务对应源码，缺正文才取已确认关联的脚本。文件放任务 `js/`，保留 URL、hash、asset/记录 ID、采集时间。引用资源用于静态分析，不自动把资源宿主扩为测试范围。不猜 `assetx_api` 下载端点，不把 `include_raw=true` 当获取正文的通用办法。
3. **局部追踪**：从代码找 method、base URL、路由/operation、参数编码、鉴权或签名包装、对象 ID、状态与响应消费。跟 API 客户端、业务 chunk、配置及版本分支，补尚未覆盖的 lazy chunk。JSR 用于确需调试的分支；没有 JSR 时用源码、本机工具、页面及已有流量继续。
4. **基线与验证**：映射到实际可执行的功能，取得正常或等价请求/业务结果、调用身份、对象归属和应成立的约束。按具体假设选择能区分解释的验证，核消费者、终态、影响与恢复，沿用 [证据规则](research-evidence.md) 和 [功能深挖](feature-deep-investigation.md)。已有请求和受控对象优先复用。
5. **回写与续接**：新功能、入口或变体进入现有 feature/case，记录来源、实际结果与下一步。hash、接口构造或状态变化只重开受影响分支，重复资产不触发重复喷测。目录/JS材料要进入研究闭环，不能停在已导出 URL/已下载 JS。

普通权限的索引和公开 JS 可以推进分析，不因缺 `assets:raw` 停全部研究。确需原始样本再核权限。密钥样式字符串、风险评分及源码线索进入候选，实现与实际权限效果另行确认；敏感材料留当前任务必要证据，不进入跨任务摘要。

## 单条映射与收尾

平台工具/参数、原始导出、时间及分页状态留任务 `{名}_dig/`；URL 入口写 `资产/`，脚本正文写 `js/`。单条路径、JS、变化用稳定 `source_id` 和原记录定位，映射到具体 feature 的 `source_refs` 与后续 case。一份批次文件引用不能代表所有条目已分析。

只查域名、仍有下一页、仅关键 JS、缺正文或重要路径未映射，分别保留为待取得/待分析。重复、越界、无关或退役条目写明理由；空结果、权限缺口和工具故障不写成已测/安全。换目标前把未完成材料和下一验证写入现有队列、线程必读，不用新增域名数量替代处理线索。

新导出或收尾有缺口时，可用只读离线规划器：

```powershell
node <框架根>/bin/research/assetx-intelligence-plan.mjs --input <任务dig中的captures.json> --scope <当前范围scope.json> --ledger <现有feature-ledger.json> --out <任务dig中的新plan.json>
```

捕获格式为 `{ "captures": [{ "tool": "assetx_paths", "arguments": { "host": "app.example.test", "page": 1 }, "response": { "items": [], "total": 0, "page": 1, "size": 50, "has_more": false } }] }`，填实际返回，不制造成功响应。scope 使用明确的 `hosts` 和/或 `urlPrefixes`；host 默认精确，子域须显式 `includeSubdomains`。`--ledger` 可省略。规划器提示采集缺口、单条映射和下一步，不发请求、不改账本、不判漏洞或覆盖；未知结构、错误和空结果分开。源码已保存时再按需做 [静态操作对账](feature-surface-ledger.md)。

续跑确需核变化时在 scope 声明 `reviewChanges: true`，账本仅用于单条映射，不因为存在账本就强制查询变化。规划器的 `capture:N#...` 指传入的捕获序号和记录位置，登记账本时换成实际导出文件与对应记录定位，不原样当文件路径；已有稳定 `source_id` 可以直接引用。非实质的采集时间/评分变化复用映射，代码 hash/正文或变化字段的实质版本更新才列为待复审材料。

## 故障分流

工具未暴露或连接失败，分开检查注册、独立握手和宿主工具目录；支持的本机等价读取可继续，记实际来源。401 核 token，403 核对应 scope，参数错误回 schema。空列表仅表示该过滤与该响应没有记录，缺正文另留缺口。平台分支受限时，已有情报、页面、流量和正常请求等独立分支继续。
