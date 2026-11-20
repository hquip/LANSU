> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# DNSLog API v1.0.0

来源：用户于 2026-10-26 提供的平台 API 文档及新域名。基址 `https://codexmercury.com`，登录入口 `/login`，管理页 `/profile`。这份接口说明不是某个 SRC 的官方 SSRF 靶证明；官方验证地址仍按当前 SRC 的规则记录。

所有 API 请求需鉴权：脚本优先 `X-API-Key: <本机密钥>`，已有 JWT 会话也可使用 `Authorization: Bearer <token>`。不将鉴权值放到 query 或回连地址。

| 方法与路径 | 参数与用途 |
|---|---|
| `GET /api/v1/dnslog/subdomain` | 返回 `full_domain`、`subdomain`、`domain`、`domains`、`expires_at`；完整回连域名与API查询标签分别使用 |
| `GET /api/v1/dnslog/check` | 必填 `subdomain`，使用分配结果的单标签字段，不传完整域名；`protocol=dns/http/all`（默认 all），`since` 为最近 N 秒（API 默认 0、不限时间），`limit` 默认 20、最大 100 |
| `GET /api/v1/dnslog/logs` | `page` 默认 1，`page_size` 默认 20，可选 `subdomain`；本技能客户端要求明确子域名筛选 |
| `GET /api/v1/httplog/logs` | `page` 默认 1，`page_size` 默认 20；未声明服务端子域名筛选，常规 case 取证优先使用 check 的 http 模式 |
| `GET /api/v1/summary` | 无参数，当前账户 DNS/HTTP 总览 |
| `GET /api/v1/redirect/spec` | 当前302跳转链完整规范；本轮实测version 1.0 |
| `POST /api/v1/dnslog/redirect` | 必填最终HTTP/HTTPS地址url；hops默认1、可选1/2/3；可选当前用户的subdomain与已配置domain；生成不访问最终地址，详细语义见[302参考](redirect-302.md) |
| `POST /api/v1/profile/apikey` | 生成或设置密钥；本技能不调用。空请求体随机生成，或传 `{"api_key":"..."}` 设置 32–64 位、仅字母数字及 `- _` 的自定义值；成功响应仅返回完整密钥一次 |

`check` 返回 `received`、`dns_count`、`http_count`、`total` 及最近日志列表。`received=true` 是观察命中；需要结合协议计数、来源与实际业务边界判断，不是漏洞自动确认。API 文档没有指定返回包装、日志字段或唯一子域名申请的额外端点，客户端不臆造 POST 申请接口。

新域名线上实测：现有 `X-API-Key` 能读取分配、统计与日志，未提供密钥的同一分配接口返回401。check 传完整 `full_domain` 返回400“子域名格式无效”，改传分配响应中的 `subdomain` 标签返回200；响应含 `dns_logs/http_logs`。客户端据此提前拒绝 check 的完整域名输入。DNS日志列表返回 `data/has_more/page/page_size/total`，分页缺口独立保留；未验证平台是否接受额外回连标签。

`summary` 返回：`dns_total`、`dns_today`、`http_total`、`http_today`、`total_logs`、`today_logs`、`active_subdomains`（最近 24 小时有 DNS 记录的子域名数）。总览不是当前 case 的覆盖统计。

客户端默认 `check --since 300` 以减少历史命中混淆，可按真实观察窗口设置；`--since 0` 表示明确读取不限时间记录。每次查询只发一个GET，redirect创建只发一个POST，均无自动重试、隐式分页或后台轮询。网络失败、鉴权失败、非JSON或超过1 MiB的响应均返回明确错误；日志列表有界不代表全部记录已取完。
