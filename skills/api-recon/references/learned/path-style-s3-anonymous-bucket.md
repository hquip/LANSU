# path-style S3 匿名桶枚举与敏感对象取样（只读）

## 触发形态
单主机单端口用 path-style 承载多个桶：`<TARGET_URL>/<bucket>/<key>`。
`<bucket>.s3...` 这类虚拟主机式域名在内网/靶场通常不可解析，只能走 path-style，不要因 vhost 解析失败判定"无对象存储"。

## 只读核查顺序（串行，一步一条）
1. **确认服务类型**：`GET /` 是否返回 S3 风格 XML（`ListAllMyBuckets`，或错误体含 `<Code>AccessDenied</Code>` / `<Code>NoSuchBucket</Code>`），有 `x-amz-*` 响应头更明确。返回纯 HTML 首页则先按静态站处理，不要硬套 S3 结论。
2. **桶名从公开桶线索拿，不做字典爆破**：
   - 首页导航/README/robots.txt/前端 JS/错误页常直接写出内部桶名；
   - 更常见的是"迁移公告"形态：`数据已迁移到 X 桶`、`X 桶 ACL 尚未加固，不应公开可读` —— 这条线索同时就是"非设计公开"（误配）的证据，务必原文摘录进报告。
3. **列对象两种形态都试**（不同实现只开其中一种）：
   - `GET /<bucket>/` → 目录式索引；
   - `GET /<bucket>/?list-type=2&max-keys=N` → `ListBucketResult`（记录 `Name` / `KeyCount` / `Key` 列表）。
   - 一桶一条即可判定，不翻页枚举全桶。
4. **取样判危害，只取少量精确 key**：`README*`、`.env`、`*credential*`、`*secret*`、`*password*`、`*backup*`、`*.yaml`、`*.json`、`flag*`；单桶 ≤10 条，不做全量下载。
5. **排缓存/代理回放**：对命中的敏感对象再取一次带唯一查询串（如 `?v=1`）并加 `Cache-Control: no-cache`，两次内容一致才算稳定证据；两次必须各自进流量库可回读。
6. **定级与误报边界**：
   - 设计公开：桶在首页被显式链接、内容是图片/JS/CSS、README 明说公开演示数据 → **不登记为漏洞**；
   - ACL 误配：桶无任何公开入口，且注释/README/策略声明"不应公开"，匿名却能 ListBucket + GetObject → 登记，按"匿名可读范围 + 声明不应公开 + 实际敏感对象"定级。
7. **红线纪律**：不试 `PUT` / `DELETE` / 桶 ACL 写操作；读到凭据即停，不横向、不拖库。桶内密钥与口令一律脱敏归档，**不联网验证其真实有效性**；形态像文档示例/占位串（`example` / `dummy` / `xxxx` / `CHANGE_ME` / 第三方文档通用示例 key）要先剔除出定级依据，否则复核会判"影响面夸大"。

## 常见误判
- vhost 形式解析失败 ⇒ 错判"无 S3"。改 path-style 再试。
- `GET /<bucket>/` 返回 403 就收手 ⇒ 漏掉只开 `?list-type=2` 的实现，或反之。
- 把 CDN/public-read 静态桶当漏洞 ⇒ 必须给出"设计公开 vs 内部桶"的对照。
- 看到 `*credential*` 对象直接写"可接管第三方支付/云账号" ⇒ 需先过示例值剔除，危害以可自证事实（flag、生产主机+口令结构、内部域名）为准。

## 证据绑定
报告里每条主张（基线 / 证明 / 排缓存 / 指纹一致）都要有可 `traffic_get` 回读的流量 id；写不进去的对照不要写进 observed。
向平台提交/验证接口发出的请求若 URL 或头里带平台 token，只引用响应侧 `correct` / `awarded` 字段，请求侧凭据不落正文、不进证据快照。
