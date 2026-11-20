> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 小程序渗透测试手册（微信 / 支付宝 / 抖音小程序 —— 解包抽接口 → 云开发越权 → 回后端打）

**先区分业务与宿主**：本篇主要描述小程序业务代码与后端。若目标是开发者工具、模拟器、内置预览，或预览内容可调用宿主网络/调试能力，还须读取[预览宿主信任边界](../../pc-client/references/preview-host-boundaries.md)及[PC客户端入口](../../pc-client/SKILL.md)。记录内容来源→网络实现→本机服务归属/权限→执行上下文→额外能力，不因出现“小程序”就只回后端；任何一层未核均保留未知，不能由同源策略差异直接判RCE。

> **SRC 定位（先记死）**：小程序 = **前端全公开的 Web**，源码就在你机器上（解包即得），比 H5 更好逆。第一出货同 App——**解包抽后端接口 + appId/密钥 → 回头当 Web/API 打越权/注入/未授权**（接 `idor-test`/`injection-test`/`ssrf-test`/`oauth-jwt-test`）。小程序**独有的大面是云开发（CloudBase / 云函数 / 云数据库）未授权**——这是 H5/App 都没有的、国内 SRC 高发高危面。加密请求体抓明文走 `capx-capture-guide.md`（capx 走 skill，小程序 hook 见 `skills/capx/SKILL.md` §9），本篇讲**解包 + 云开发 + 本体**。
>
> 与 `dig-scope` §4 对齐：小程序 = **本站面**，逆出的 appId / env-id / 网关 / path 按本站钥匙用。

## §0 红线（不可违反）

1. **只在授权目标上做**；只测**自己的账号 / 自己发起的会话**，不碰真实用户数据。
2. **无害验证**：云数据库越权只 `count()` / 读**一条非自己**的数据即证，**不 `.get()` 全量拖库**；云函数只调**只读型**证明可未授权调用，**不调写 / 删 / 扣费 / 发券型**；appSecret 只证能换 `access_token`（调一个只读接口如 `getcallbackip`），**不真群发模板消息 / 不改菜单**。
3. **不改包上架 / 不二次分发**；不碰支付真实扣款、不清库存。
4. 逆出的密钥 / env-id / session_key 写报告**打码**，不明文外发、不入 git。

## §1 拿包 + 解包（微信为主）

**包在哪**：
- PC 微信：`Documents\WeChat Files\Applet\{appId}\` 或新版 `WMPF\...\packages\`；文件 `__APP__.wxapkg` + 分包 `*.wxapkg`。
- 手机（需 root / 或用 PC 包更省事）：`/data/data/com.tencent.mm/.../appbrand/pkg/`。

**解密 + 解包**（PC 新版微信 wxapkg 是 **AES 加密**的，key 由 appId 派生，解包工具自动处理）：
```bash
# unveilr（现代、支持新版加密，首选）：一步解密+解包
unveilr "路径\{appId}\__APP__.wxapkg"      # 产物：还原 app.json / pages/*.js / *.wxml / *.wxss
# 或老工具 wxappUnpacker / CrackMinApp（新版加密可能要先手动解密再 unpack）
```

**抽料（第一出货，同 App，全在 JS 里）**：解包产物是**纯文本 JS/JSON**，直接 `rg`（不像 APK 有二进制坑）：
```bash
rg -n "https?://[a-z0-9.-]+" 解包目录/            # 后端接口 host（含内网 / 测试环境）
rg -n "(appid|secret|ak_|sk_|LTAI|AKID|AKIA|apikey|token|env['\"]?\s*[:=])" 解包目录/
rg -n "(wx\.cloud|cloud://|callFunction|tcb|database\(\)|\.collection\()" 解包目录/  # 云开发指纹（§2）
```

## §2 云开发（CloudBase / 云函数 / 云数据库）—— 小程序独有大面

**识别**：解包代码里出现 `wx.cloud.init({env:'xxx-yyy'})`、`cloud://env-id.xxx`、`wx.cloud.callFunction`、`wx.cloud.database()`、`tcb`。拿到 **env-id** 就有了云资源的钥匙。

| 认（面） | 打（无害验证） | 出什么算成 | 假点 |
|---|---|---|---|
| **云函数未授权调用** | 拿 env-id + 函数名，绕小程序直接调：HTTP `POST https://{env-id}.service.tcloudbase.com/web?...` 或用 CloudBase CLI / `@cloudbase/js-sdk` 匿名调用。云函数常默认信任「小程序内即合法」、**函数体内无鉴权** | 未授权调到**只读型**函数返回了后端数据 / 执行了本不该匿名执行的逻辑 | 函数体内自己校了登录态 / 每个函数都验 `openid`；只能调到 echo 型无害函数 |
| **云数据库越权** | 云 DB 权限默认「仅创建者可读写」，**配错成「所有用户可读」/「可读写」** 是高发。匿名 `db.collection('users').count()` / 读**一条非自己**记录 | `count()` 返回全量条数、或读到别人的记录 = 权限配置错，越权读（可读写=越权改） | 权限是「仅创建者」→ 匿名返空 / 报错（写清是权限挡的） |
| **云存储越权** | `cloud://{env}/...` 匿名列桶 / 下敏感文件（`getTempFileURL` / 匿名 download） | 匿名列出 / 下到他人文件 | 桶权限收紧、需登录态签名 |

**无害红线（云开发）**：越权读**只取 `count` 或一条**证明，绝不 `.get({})` 全量导出；可读写只证「能写自己一条并删掉」，不改别人数据；云函数只调只读证存在。

## §3 小程序本体面

| 面 | 怎么测（无害验证） | 出洞点 |
|---|---|---|
| **appId + appSecret 打进包** | 解包搜 `appSecret` / `secret`。若**服务端 secret 被打进小程序包**（错误做法但常见）→ 换 `access_token`：`GET api.weixin.qq.com/cgi-bin/token?grant_type=client_credential&appid=&secret=` | 拿到 access_token = 可调服务端接口（群发/模板消息/改菜单/用户列表）——**只读验证一个如 `getcallbackip` 即停** |
| **storage 明文敏感** | 微信开发者工具 / 逆代码看 `wx.setStorageSync('token'/'session', ...)` 是否明文存登录态、身份证、手机号 | 本地明文 token / session，配合共享设备场景 |
| **开放数据签名绕过** | `getUserInfo`/手机号 `encryptedData`+`iv`+`signature`，服务端若不校 signature / session_key 复用 | 伪造用户信息、手机号绑定绕过 |
| **web-view 组件任意跳** | 小程序 `<web-view src>` 若拼用户可控参数、业务域白名单可绕 | 载任意 URL、钓鱼、参数注入回内部 H5 |
| **客户端侧校验** | 价格 / VIP / 次数 / 库存在小程序端算或可改请求 | 改价资损、越权解锁付费（同 `logic-test` 0 元购思路） |
| **第三方 SDK 密钥** | 同 App —— 见 `mobile-app-test.md`「第三方 SDK / 云配置密钥面」 | 友盟/极光 masterSecret、地图/支付 SDK key |

## §4 抓包（只引，不重复）

请求体二次加密 / 拿运行态明文接口 → **走 `capx-capture-guide.md`**（capx wxhook 小程序 JS 层拿明文，端点见 `skills/capx/SKILL.md` §9）。抓到的请求与 §1 解包出的 path **合并进本站接口清单**（`dig-scope` §4.2），按 Web/API 打。

## §5 支付宝 / 抖音小程序（差异）

- **支付宝小程序**：包 `.amr` / tiny，工具 tinypack 解；云用**支付宝云 / mPaaS**，同样查未授权云调用；`my.cloud` / `my.request`。
- **抖音小程序**：`ttapkg`，字节云；`tt.request` / `tt.cloud`。
- 上述是小程序业务分支的材料路径；开发者工具与预览容器的宿主隔离须另按[预览宿主边界](../../pc-client/references/preview-host-boundaries.md)核对，不因业务后端已检查而略过。

## §6 SRC 落地（定优先级）

本节描述业务分支。开发者工具/模拟器中的预览宿主另有独立边界，保持已有证据与待核case；不存在适用线索时说明依据，不把本节完成当整个客户端覆盖完成。

- **主线（最稳）**：解包抽出的**接口 path** → 并本站清单当未授权/越权/注入打（`idor`/`injection`）。小程序接口常比 Web 端**多且旧**。
- **云开发未授权**（小程序独有高危）：云函数匿名调 / 云 DB 越权读写 / 云存储匿名 → 按未授权访问·越权成稿，命中即中高危。
- **appSecret 泄露** → 服务端接口接管，高危。
- **回 Web 越权/注入** → `idor`/`injection`/`ssrf`。

## §7 工具箱

`unveilr` / `wxappUnpacker` / `CrackMinApp`（解包解密）、微信开发者工具（调试/看 storage）、`@cloudbase/cli` + `@cloudbase/js-sdk`（云开发匿名调用验证）、`capx`（抓包 wxhook）、`rg`（抽料）。

## §8 落地引哪篇

- 开发者工具/模拟器/内置预览与本机调试服务 → [预览宿主信任边界](../../pc-client/references/preview-host-boundaries.md)，宿主隔离与小程序业务分开记录
- 抓包（小程序 wxhook / 加密体明文）→ `capx-capture-guide.md`
- 解包出接口回 Web → `idor-test.md` / `injection-test.md` / `ssrf-test.md` / `oauth-jwt-test.md`
- 第三方 SDK / 云密钥 → `mobile-app-test.md`「第三方 SDK / 云配置密钥面」+ `info-leak-test.md`
- 组件指纹 / 框架 → `component-nday-test.md`
- 成稿判据 → `rules/vuln-report-format.md`
