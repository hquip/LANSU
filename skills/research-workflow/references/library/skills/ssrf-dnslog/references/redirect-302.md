> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# DNSLog HTTP 302跳转链

规范来源：[平台完整接口规范](https://codexmercury.com/api/v1/redirect/spec)，本文记录既有 version 1.0 接口约定，不表示当前会话已请求或核实平台状态。API基址与鉴权使用技能本机配置；现场以当前返回和证据时间为准。

## 生成与返回

`POST /api/v1/dnslog/redirect`，请求头`X-API-Key`与`Content-Type: application/json`。必填url为完整HTTP/HTTPS最终地址；hops可选1、2、3，默认1，url最大8192字节。可选subdomain为当前调用者已有分配标签；省略时分配全新24小时标签。domain可选择平台已配置的callback域名，不用它更改管理API origin。

```json
{
  "url": "https://example.com/",
  "hops": 3
}
```

返回包含redirect_url、steps、subdomain、check_path；实测还包含domain、full_domain、target_url、hops、expected_http_hits、expires_at。steps各项给出step、url、status_code、location和remaining_redirects。

hops是**最终地址之前的302响应总数**：3跳为`/redirect/3 → /redirect/2 → /redirect/1 → 最终地址`，预期三条callback HTTP命中，最终地址的响应另计。生成链接不访问最终地址，也不能把生成结果作为实际跟跳证据。callback不要求API鉴权，但必须使用已登记的prefix。

callback示例为`http://<prefix>.<domain>/redirect/3?url=<编码后的最终地址>`，也支持`/redirect?url=...&hops=3`。调用者使用API返回的完整redirect_url，避免手工二次编码改变最终URL。

## 查询每跳实际日志

原样保存返回的check_path。实测结构为：

```text
/api/v1/dnslog/check?subdomain=<分配标签>&protocol=http&since=3600&limit=100
```

使用同一API凭据调用管理端的该相对路径；客户端`redirect-check`会校验固定check路由、参数和上限，再发出GET，不将鉴权头交给callback或任意完整URL。使用新标签可隔离旧记录；复用标签时同时核任务阶段、时间窗和每条路径，不把历史命中混进本轮。

读取http_logs中的实际每跳请求与响应：实测字段含status_code、path、method、created_at及response_headers/response_body；response_headers是多行HTTP头字符串，Location在该字符串中，不要只按JSON头对象解析。具体字段仍以实际平台结果为准，不只看http_count。已有block/custom HTTP规则优先于动态302，日志若是403/其它响应应先核该规则或链条状态，不能把expected_http_hits写成实际发生。

## 接入SSRF证据

先核当前功能是否需要重定向路线：官方靶可直接验证时不强行包一层；只有真实调用或实现表明消费者会跟跳，才用受控链区分首跳检查、逐跳检查与最终请求。入口在提交阶段就拒绝DNSLog首跳时，302链尚未被消费，不能称作已绕过，也不能靠增加hops解决。需要绕过哪个约束按 [验证分支](../../skill/知识库/ssrf-validation.md#bypass-decision) 定位；生成器不是通用白名单绕过器。

先按现有规则选当前允许的完整最终地址。若使用SRC官方靶，保留官方URL/method及要求，不能因经过自建302就修改官方路径或把它包装成未知私网/元数据目的地。业务消费者不支持官方方法时单列限制。

同任务策略中的supplemental_targets记录实际投递的redirect_url与控制依据；case同时记录生成结果、预期steps、最终地址、允许目的地依据，以及check_path查询与实际逐跳日志。现有选靶检查器只核记录的初始完整URL，不会访问302链或自动验证所有Location；每跳及最终地址的范围需要当前会话核实，初始ready不代表整条链已审查。

将可观察结果分开：

| 结果 | 当前支持的结论 |
|---|---|
| 创建返回redirect_url | 平台已生成配置，不证明目标请求 |
| DNS命中 | 某组件解析了名称，后续连接与请求者待核 |
| 第一跳HTTP/302日志 | 某组件访问首跳，不证明跟随 |
| 后续各跳日志与Location对应 | 支持该观察窗口内跟随相应跳数，继续核实际请求者 |
| 最终资源或官方结果被观察 | 保留最终请求/响应及业务结果证据，与初始输入和消费者关联 |
| 正常远程导入完整跟跳 | 可作为基线；仍需有依据的应拒绝边界和对照才能确认SSRF缺陷 |

302对POST的处理可能变成GET，不能假设与307/308一致；按每跳实际method解释。同一实验不要同时由研究者直接打开和向目标投递；本机自检使用专用标签并明确标researcher_selftest，不能纳入目标漏洞证据。

生成响应超时/格式不明时保留“可能已分配”的状态，不循环POST。日志为空可能是未触发、未跟跳、缓存、过期、出网或采集问题，不能独自证伪整个功能。
