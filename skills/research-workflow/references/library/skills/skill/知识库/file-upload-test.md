> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

> 写不写只认 `rules/vuln-report-format.md`。本篇是测法：别停在能传能下，跟可执行/路径/SSRF/跨用户业务对象。
> 短表指针用标题搜。PHP 马 / GIFAR / ImageTragick / 英文附件已砍；没对象存储不要空打跨桶。

# 文件上传漏洞测试手册

## 测试流程（开场）

找上传点（头像/附件/导入/富文本）→ 先传正常文件看路径、是否重命名、落 CDN/OSS 还是本机、能不能直接打开。别停在能传能下：跟覆盖他人对象、带签读、可执行/路径/SSRF。后缀/Content-Type/解析绕过现场按栈自己变。

文档/媒体外联按 [资源场景](../../../rules/ssrf-resource-scenarios.md) 选择真实格式：图片、PPT/PPTX、PDF、MP4、HLS分别建立正常基线，区分载体URL与内部引用目的地，继续追预览、转换、查看、下载及worker。PPTX规范图片外链仍取决于实际解析器；普通超链接、PDF文本或MP4元数据中的URL不自动触发请求。框架支持有效PNG/PPTX/PDF/MP4本地基线与受策略校验的PPTX/HLS引用；不改固定官方地址/方法、不把PPTX改名PPT。请求已发生但产物失败时保留网络证据，另核请求者及产物映射。

## 上传即被解析 / 转换 / 转码触发 RCE（被动触发，独立一类）

认：上传后被服务端转码、缩略、加水印、转 PDF、预览、提元数据或 OCR；可能异步触发，也可能需要独立业务动作。文件被接受不证明进入某个解析器，有旧版组件也不保证触发漏洞。核真实格式、部署版本/配置、受影响解析路径、worker、触发与最终产物；无需公开访问原文件也可能有处理链。

验证（正常有效文件→真实消费者→适用性→最小观察；不从文件扩展名/耗时猜定转换器）：

- **图片 / ImageMagick / ExifTool**：先核实际二进制、策略、受影响格式及解析阶段；历史 delegate/元数据问题仅为检索方向，版本与配置适配后在隔离副本核最小效应。
- **PDF/EPS/PS / Ghostscript**：核实际转换命令、构建补丁、SAFER/外层限制及输入可达性，不因旧版本或解析报错确认执行。
- **视频/音频 / FFmpeg**：核清单/协议和内部引用是否受支持；连接、请求、本地文件读取与执行分别举证，走 SSRF/路径专题。
- **Office / LibreOffice**：核消费者、宏策略、事件触发、转换参数和部署，不假设上传宏会自动运行。
- **Markdown/HTML / Pandoc / PDF engine**：转换器与下游引擎分别核来源、版本和文件/网络访问能力；先用自有非敏感夹具，不默认读取服务器文件或调用宏/进程。
- **Office/SVG/XML → XXE**：走 `xxe-test.md`；**表格导入 → CSV 公式注入** 走 `csv-formula-injection-test.md`。

证据分层：DNS/HTTP 记录先归因到真实请求者与触发阶段；延时只作待复核线索；产物含受保护文件内容只证明文件读取，且须排除输入原样回显。RCE 必须另有可归因的实际命令/代码执行输出或 trace 与正常/变体对照，不能从外联、文件读取或版本命中直接推出。按已取得的层级收口，**不写马、不翻无关文件、不横移**（同 `component-nday-test.md` §3 方法学）。组件指纹与 CVE 明细见 `component-nday-test.md` §2.5；触发口编排见 `剧本/上传口` 第 6 步。

### STS / 对象 key 通配覆盖（短表有指针）

认：对象存储（BOS/OSS/S3/TOS 一类）上传先申请 STS/预签名；对象 key 常是文件 md5；桶名按日期或批次递增。或 assumerole 一类领钥匙口，请求里的 `filename` / `Action` 会被拿去拼 Policy。下面 xluser / AES / `1.jpg` 是常见皮，**没有这字仍打通配**。

打：

1. 申请凭证的 `identifier` / `key` / `object` / `prefix` / `filename` **长度不校验**时，试 `*`、`**`，再试**置空**和 `/`（有的实现空前缀 = 整桶）  
2. 一个 `*` 可能落到空桶；**两个以上**可能命中当前业务桶，凭证 `key` 变成通配当前桶  
3. path / `actionName` / 拼进 Policy 的路径参试 `../../../`、`../../../&/../../`，看签出来的范围是不是扩到根  
4. 别人文件的对象 key 往往是 md5：打开文档页，在 JS/接口里搜 `md5sum` / `md5`，不用下载、不用付费  
5. 用刚领到的 STS，仅在获授权的同策略前缀创建唯一的自有 canary，再覆盖、回读并清理；不把 path 指向他人或官方现有对象  
6. assumerole 另打一枪：`filename=*-*`（或 `*`）、`Action=*`。有的实现是**后段 Policy 盖前段**，钥匙变成整桶。通了先核对 `list_objects` 与有效策略，写入/覆盖/删除仅限同策略前缀自建的 canary。**List/Delete 403 别停**：根据已有线索核对读写权限，PUT 不触碰他人 key。领钥 XHR 不带登录头也打。**sibling drive 匿名票 `illegal user id` 不等于本网关也拒**：匿名 xluser 票过闸的 STS 口照打。query `upload_dir`/`dir` 原样进 OSS Policy 时填 `*`。页面走 CDN 时，强制刷新或等缓存过完再验收  
7. 仅对自建 canary 验证 `x-cos-acl: public-read`、`x-cos-grant-full-control: id="你的UIN"`（OSS/S3 对等头一样），核对实际 ACL/控制身份并恢复；这只证明该测试对象的能力，不把 200 或合法自有对象权限变更写成接管
8. 没有「文件已存在」预言时仍猜短原文件名（`1.jpg`/`2.png`/`5.jpg`）匿名 GET CDN。token 口若前端写死 AES/盐，未登录自己算 sign，`filename=*` 常直接下发 appId+bucket，CDN 前缀拼出来就能下**他人证件照**  
9. **落地页写死 supabase / nocode `role=anon` JWT 时，rest 表 CRUD 不是终点。** 带 `apikey` + `Authorization: Bearer` 打 `POST /storage/v1/object/{桶}/{官方前缀/探测key}`。官方封面/案例图常在 `use-cases/`、`covers/` 一类前缀。第一次 POST 自己的探测文件；同一对象名再 POST，头加 `x-upsert: true`，正文改成另一串标记。公开 `GET /storage/v1/object/public/{桶}/{key}` 对照两次正文。**不要真盖官方运营图**；同前缀能盖自己刚传的只证明该 key 可写。官方/他人对象权限需核有效策略、对象归属条件或静态等价证据，未知范围保留。打完 DELETE 探测文件。rest `/rest/v1/` 403 别停，存储 REST 常另开。

算成：自建 canary 的覆盖、回读及恢复证明该 key 的实际能力；只有有效策略、对象归属条件或静态等价证据支持同一未经授权身份能改其它受保护对象时，才说明该范围及适用前提。只证明自有 key 可写不能升级成他人/官方对象可覆盖，也不据此证伪尚未验证的范围。

假点：有效策略已约束为本职可写的自有对象；通配请求实际被拒绝。废桶、CDN 未刷新或只测到自有 key 时写清证据局限，不能推广成其它范围安全或可写。单站没中不删短表这行。

和 S3 预签名「改自己的 Content-Type」、和「带签 URL 改租户读他文件」、和下面「桶策略对匿名全开」「签名没绑 Host」「签名覆盖 Content-Type」都不是一条：本条是 **凭证范围被通配成整桶，覆盖或清掉他人对象**。

### 签名没绑 Host（短表有指针）

认：已有对象存储签名 URL，并有签发器/验证器实际资源绑定不足的线索。先核厂商、算法版本、域名/桶/路径/方法/query 的规范化与签名范围；不能把不同产品的字段当相同语义。AWS S3 SigV4 要求签 host；缺少字段可能是无效请求、其它算法或自研代理，而非已证绕过。见 [AWS 规范](https://docs.aws.amazon.com/AmazonS3/latest/developerguide/sigv4-query-string-auth.html)。

打：

1. 在已授权对象恢复正常签发/使用基线，确认各签名字段的真实作用及资源映射。
2. 仅在另一已授权受控桶/对象上做单变量资源绑定对照，核实际请求的桶/key、身份、允许范围与最终结果；证书 SAN 同属不证明有权测试该桶。
3. method、path、query 均可能进入签名；新增 uploads 或换操作不自动沿用原签。失败先核规范/协议和权限，不能把多个失配请求当有效负例。

算成：签名实际授予了原本不应允许的受控资源/动作，并有有效基线和应拒绝对照；正常跨别名访问同一对象、合法共享和已授予的跨桶权限排除。

假点：签名罩住 Host；换域 403；只有自己这个桶。单站没中不删短表这行。

和 STS `*`（钥匙范围被通配）、和带签 URL 只改租户字段 **不是一条**：本条是 **Host 没进签名，同一把签能打到别的桶**。

### 签名覆盖 Content-Type（短表有指针）

认：对象内容你能控（自己传的或 STS 能盖的）；对象上的 Content-Type 被卡死（image/jpeg 一类）；手里有临时钥或能再出预签名。

打：

1. 上传时改 CT 那一枪还打（`text/HtMl`、`text/html,image/png`）。那是「签的时候没把 CT 签进去」。  
2. **事后再签**：用临时钥给**已有对象**出一枪带 `response-content-type=text/html`（COS/OSS 支持签名覆盖响应头）的 GET。  
3. 用这把新签 URL 在浏览器打开，不要只看 curl 的 Content-Type。

算成：浏览器真实执行还须核 origin、sandbox/CSP、投递及允许能力；独立存储域正常托管 HTML 不自动是主站存储 XSS。下载仍附件/原 CT 仅限定该路径，参见 `xss-test.md`。

假点：签名接口拒这个参；只能改自己不可达的对象；`X-Content-Type-Options: nosniff` 且 CT 仍是图。单站没中不删短表这行。没对象存储、没临时钥不要空签。

和「上传 PUT 时改 Content-Type」不是一条：那条改的是**写入时**的类型；本条是 **读的时候用签名把响应头盖成 HTML**。

### webpack 明文对象存储永久钥（短表有指针）

认：管理台 / 运营后台 webpack 把生产 `accessKeyId`+`secretAccessKey`（MSS / S3 一类永久钥）打进 JS。或 Weblogic `/console/login/LoginForm.jsp` 内联 `_reportCfg` 一类的 `SRV_` 钥。上传签 `getUploadSign` 是前端 HMAC-SHA1 算 policy，不是走登录后的 STS 口。policy 里 `starts-with $key` 经常是空串。

打（不登录）：

1. 抄 online/prod 的 AK/SK（实值只进报告）  
2. 自己算 POST policy，expiration 拉长，`starts-with $key` 按 JS 原样（空就空）  
3. POST 桶：对照假签 `SignatureDoesNotMatch`、无签 `conditions has no signature`  
4. 在获授权的同策略前缀创建唯一自有 canary，PUT/覆盖后回读，最后 DELETE 并核对恢复。官方页面已经引用的对象不修改，其写权限以有效策略/静态等价证据核实  
5. List/PUT 403 别停：先 `GetBucketLocation`。对照假 AK `InvalidAccessKeyId`。页面桶名拼错（staic/static）试邻近  

算成：凭证有效性按认钥闸；自有 canary 的实际写入与覆盖单独记录。要说明他人/官方对象可覆盖，须有有效策略及对象条件或静态等价证据，不能由自有 key 可写直接推出；未知范围保留。

假点：InvalidAccessKeyId；只能传到固定前缀；getUploadSign 其实是 SSO 接口没有本地钥；钥过期。密钥实值不进库。单站没中不删短表这行。

和 STS 通配（先申请临时票）、和桶策略对匿名全开（不用钥）、和 viewer XOR 藏 COS 永久钥（要解开再问 AccountId）都不是一条：本条是 **webpack 明文永久钥 + 前端自己算签**。

### 桶策略对匿名全开（短表有指针）

认：官网/控制台的图、使用指南、协议直接挂在 OSS / cloudrun 一类桶域名上；桶根或 `?policy` / GetBucketPolicy / 等价策略接口能拉开，语句是全 Allow。

打：

1. 策略能看就看；再对桶做 LIST（无 AK）  
2. 仅在获授权的同策略前缀创建唯一自有 canary 并验证 PUT/覆盖；不改官网已引用对象，也不改桶策略本身  
3. 回读 canary 核对两次标记，再删除并确认恢复；指南、协议、站点图的权限范围只核有效策略、归属条件或静态等价证据  

算成：canary 对照结合有效策略、对象条件或静态等价证据，证明匿名调用者能够修改本应受保护的对象，并说明适用范围。匿名 LIST 或自有新 key 可写不自动证明官方现有对象可覆盖；缺范围证据保留未知，不修改真实官方对象取证。

假点：策略只读不能写；PUT 只能落自己前缀；下到的本来就是公开静态页。单站没中不删短表这行。

和 STS `*`（要先申请凭证、key 打成通配）、和 filename `../` 穿越租户目录、和 Azure 容器级 SAS 都不是一条：本条是 **桶策略对匿名放开，不用凭证**。

### 存储代理 sign key=/（短表有指针）

认：业务网关把对象存储代理成 `/api/storage/sign`（或同类 sign），query 只吃 `key`。`key=/` 或 `key=.` 回 S3 `ListBucketResult` XML，不是申请 STS。

打（不登录）：

1. GET `?key=/`（再试 `.`）。对照乱填 key 应 `NoSuchKey` / 400  
2. 列表里抄业务前缀（`images/` `editor-` 一类）再 GET 同一口  
3. 看对象是不是未公开素材，不要停在官网 Banner  

算成：列出并读到他人未公开对象原文。

假点：只有 app-static 公开静态；`filename=` 400 当没口。单站没中不删短表这行。和 STS 通配（先领钥）、桶策略匿名全开（直打桶域）不是一条：本条是 **业务网关自己当 List/Get 代理**。


### 制品下载详情把 uin 有无当登录闸（短表有指针）

认：软件/专有云/物料下载中心；详情 JSON 有 `DownloadURL`；前端从 Cookie 抄 `uin`/`skey` 拼 query。空身份时 URL 是空串、页面跳登录。

打：不登录 GET 详情，身份字段填非空假值（`uin=1`），不要 skey。对照空 uin。拿回的带签 URL Range GET 前几十字节看 ELF/PK。

算成：专有云安装包/内部部署文档真文件。空 uin 也出 URL → 完全无鉴权（另一条）。带签 403 / 只有公开说明书 → 没成。

### 入驻 JS 写死 fileKey（短表有指针）

认：入驻/资质 SPA 打包 JS 的 mock 或演示 formData 写死一长串密文 `fileKey`。站点根 301 到新域，**旧 host 下载口可能还活**。不要把 mock 当占位丢掉，也不要把 301 当整站废。

打（不登录）：

1. 跟新域 chunk 抄 `fileKey`  
2. 打旧 host `/json/view/file/downloadFile?fileKey=`（或同类）  
3. 对照：乱填 fileKey 应空/错，真 key 出图  

算成：私有桶执照/证件原图真下到。

假点：把 301 新域名当整站废；mock fileKey 当下占位且乱填也出同一张图。单站没中不删短表这行。密钥实值、完整 JS 不进本篇。

### 分享鉴权 false 仍下媒体（短表有指针）

认：云录制分享；鉴权接口有 `download_enable`/`view_minutes_enable`。或会议 JSON 网关根本没有 `permission/auth`（404 别停）。

打（不登录）：

1. `download-multi-record-file` **和** `sign-multi-record-file` 都打（要 `auth_share_id`+`resource_type`）。国际 JSON 网关缺 `sharing_id` 只回 `2710500 参数非法`，`auth_share_id` 和 `sharing_id` 一起带才签发 MP4；缺了会当没洞。**POST JSON 报「录制 id 不能为空」别停，改 GET query 把 record_id / auth_share_id 放进 URL。**  
2. 没有鉴权口不要当成没入口：直接打 `public/record-detail/download-multi-record-file`。  
3. 纪要/时间线 `get-full-summary` / `query-timeline` 只填 `record_id` 也试，不要默认必须带 share。  
4. COS 无 Referer 的 403 **不是终点**：带分享页 Referer 再 GET。  
5. `permission/get-cfg` 看会不会吐同会其它 record。  
6. 只拿到 url 没 GET 到 MP4 算半条，继续跟。  

算成：鉴权写 false 仍拉到真 MP4（ftypisom+体积）；或只要 record_id 出纪要全文（不是标题）。

假点：鉴权真拦了、下不到文件；只有公开说明书；纪要只要标题没有正文。单站没中不删短表这行。

### 密码分享回包带明文提取码（短表有指针）

认：分享详情 JSON 一边 `need_pwd` / `auth_level`（或同类）表示要提取码，一边 auth 对象把明文提取码放进 `pass_word`（或同类）。或落地 HTML / `syncData` 内联同一明文码。

打（不登录）：

1. 先空着提取码打查看口。对照：文件列表应空，闸字段应是要码。  
2. 同一份回包里抄明文码，填回查看口。对照：空密时列表空、填了才出 `file_id`。  
3. **落地 HTML / `syncData` 里已经有明文 `pass_word` 就直接抄**，不必先打 View CGI。  
4. 拿 `file_id` 和这份码打下载口，跟到真文件头（PDF/ZIP 一类正文），不要停在 JSON 有码。

算成：拿到提取码并下到密码分享正文，不是空密直接出文件列表。

假点：`pass_word` 是哈希抄了登不进；空密 View 已经出文件（那是无提取码分享，不是这枪）。单站没中不删短表这行。
密钥实值、完整 JS 不进本篇。
