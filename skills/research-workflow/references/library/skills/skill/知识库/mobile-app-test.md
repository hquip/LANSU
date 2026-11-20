> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 移动 App 渗透测试手册（逆向抽料 → 本体漏洞 → 回 Web 落地）

> **SRC 定位**：拿到 App，按范围和线索并行推进两条主线：**核心源码/组件/Native 信任边界**，以及**后端接口/密钥对应的业务授权**（接 `idor-test`/`injection-test`/`ssrf-test`/`oauth-jwt-test`）。WebView、IPC、文件、媒体解析等 App 本体审计不等抓包；后端业务线不能只做静态抽料。抓包/证书固定/运行时明文见 `capx-capture-guide.md`；HTTP 动态闭环见 §2.1，其证据要求不强套给所有分支。
>
> 与 `dig-scope` §4（L590）对齐：小程序 / APP / 客户端 = **本站面**，逆出的 appId / 网关 / 盐 / path 按本站钥匙用，不是「其它现场面」。

## §0 红线（不可违反）

1. **只在授权目标上做**；App 逆向 / 脱壳 / Hook 仅对**测试自己的账号与本机**，不碰真实用户数据。
2. **最小伤害不缩覆盖**：先用正常/拒绝基线，再用自有测试数据证明实际权限边界与影响；读、写、状态变化各自覆盖并保留恢复证据，不把“可达/可拉起/可列桶”泛化成敏感操作或接管。测试不做持久化、真实扣费或破坏性传播；同一影响证据充分后转其它功能/分支，不重复扩大影响。
3. **不改包上架 / 不二次打包分发 / 不上传恶意样本**；不碰支付真实扣款、不清库存。
4. 逆出的密钥 / token 写报告用**打码**，不明文外发，不入 git。

## §1 拿包 + 逆向抽料（Android 为主）

**拿包**：应用市场 / APKPure / 抓 App 内「下载·更新」链；设备已装用 `adb`：
```bash
adb shell pm list packages | grep -i <关键词>          # 找包名
adb shell pm path com.target.app                        # 定位 APK 路径（含 split）
adb pull /data/app/.../base.apk .                        # 拉出来
```

**按分支预检，不设全局工具闸**：静态审计只需安装包/源码和可用解析工具，不依赖 ADB、Frida 或 capx；组件验证需要设备或模拟器；HTTP 业务测试需要可用会话/流量；只有运行时观测、加固或加密处理需要时才检查 Frida。下列脚本仅辅助检查 Android 动态环境，失败只将相关分支标为 `tooling-blocked`，其它源码/组件/Native 分析继续：
```bash
node <skill-repo>\bin\app-preflight.mjs --package com.target.app --capx-api http://127.0.0.1:19101 --out <任务名>_dig\runtime\preflight.md --strict
```
`app-preflight.mjs` 的 READY 仅表示其检查项通过，不证明已抓到业务请求、已经附加 Hook，或整个 App 测试完成。设备掉线不阻断离线审计；没有 HTTP 的 IPC/文件/媒体解析测试用对应证据验证，不强制制造网络流量。

**反编译 + 读清单**（一步看攻击面）：
```bash
# 首选 ascgo（命令行、快、出干净 Java 源、默认只出 App 自己的包）——详见 ascgo-decompile-guide.md
ascgo list base.apk                     # 摸类结构（顶部非 android/support 的就是目标包）
ascgo getclass base.apk com.t.Xxx       # 反编译单个类读逻辑
ascgo dump base.apk -o out/             # 需要全量落盘再 rg 时
jadx-gui base.apk            # 图形看 Java 源 + 资源 + 字符串搜索（要点界面时用）
apktool d base.apk -o out/   # 拆 smali + 还原 AndroidManifest / res
# 重点读 AndroidManifest.xml：
#   android:exported="true" 的 Activity/Service/Receiver/Provider —— 外部入口候选，继续查有效权限与调用链
#   android:allowBackup="true"   —— 结合 OS/targetSdk/备份规则检查实际可备份数据
#   android:debuggable="true"    —— 可调试
#   <data android:scheme="..."/> —— deeplink / 自定义 scheme 入口
#   usesCleartextTraffic / networkSecurityConfig —— 明文流量 / pinning 配置
```

`jadx`/`apktool` 不在当前环境时，不要退回“只解压 + raw dex 正则”。用现有 `androguard` 解码二进制 AXML：
```bash
androguard axml -i base.apk -o out/AndroidManifest.xml
```

**抽料**（SRC 第一出货，全在字符串里，比动态抓包更快拿到藏起来的接口和密钥）：
```bash
# 首选 ascgo findrefs string：直接查 dex 字符串常量池、定位到 类;->方法，不碰解包目录（天然避开下面那条 21 分钟裸搜坑）
ascgo findrefs base.apk string http                     # 域名 / 接口 host（含内网 / 测试环境）
ascgo findrefs base.apk string LTAI                     # 云 AK：LTAI=阿里、AKID=腾讯、AKIA=AWS；secret/apikey/token/sign_key/salt 同理
ascgo findrefs base.apk string /api/                    # 接口 path
# 已 apktool/jadx 出了 out/ 产物时，也可对产物 grep（别对原始 apk/dex 裸搜）：
grep -rniE "https?://[a-z0-9.-]+" out/                  # 域名 / 接口 host（含内网 / 测试环境）
grep -rniE "(accesskey|secret|ak_|sk_|LTAI|AKID|AKIA|apikey|token|sign_key|salt)" out/
grep -rniE "/(api|rest|gateway|admin|internal)/" out/   # 接口 path
#   LTAI=阿里云 AK、AKID=腾讯云、AKIA=AWS；配 §4 主线 A 回 Web / 云桶
```

> **搜索纪律（解包目录别裸搜——实测栽过 21 分钟）**：上面的抽料只对**反编译 / 抽取产物**（apktool 的 `out/`、jadx 导出的 sources、自己 dump 的文本）跑，**别对还躺着原始 `base.apk`/`.dex`/`.so` 的目录裸搜**——APK/ZIP 是无换行的二进制大文件，多分支正则（`a|b|c`）在上面回溯爆炸（实测 234M `base.apk` 把一条搜索卡 **21 分钟**、返 `no matches` 假阴性，而真正命中全在旁边的文本里）。铁规：① 用 `rg`(ripgrep)、别用会逐字节啃二进制的全量遍历——`rg` 默认跳二进制 + mmap + 多线程，秒级出；② 原始 `base.apk` / 大二进制**解完就移出被搜目录**，不和产物同层；③ 显式排除保险：`rg -n "关键词" out/ -g '!*.apk' -g '!*.so' -g '!*.dex' -g '!*.arsc' -g '!*.{png,jpg}'`；④ **搜不到先疑假阴性**（卡二进制 / scope 错了 / 还没脱壳）——`rg` 秒回仍空才敢判「没有」；某工具几分钟不出 = 大概率在啃二进制，停掉换 `rg` 重来。

**加固 → 脱壳**：jadx 打开只见 `StubApp`/`SecShell`/壳类、方法体空 = 加固（360 加固 / 腾讯乐固 / 爱加密 / 梆梆）。脱壳后再逆：
```bash
frida-dexdump -U -f com.target.app        # 运行时 dump 内存里真实 dex（最通用）
# 或 BlackDex / FRIDA-DEXDump；脱出的真实 dex 直接喂 ascgo（ascgo getclass dumped.dex ...），跳过 dex2jar
```

## §1.1 核心源码与组件静态审计（独立主线，不等抓包）

**App 漏洞不等于接口漏洞。** APK/DEX 静态线要先于或并行于抓包线，专门回答：哪个组件能被谁调用、外部输入如何进入核心逻辑、是否经过权限/签名校验、最后是否落到敏感 sink。只看到 `exported=true`、一个 URL、一个 Token 或一个 SDK 名称都只是 `candidate`，不能直接成洞。

### A. 先做清单和组件分层

```bash
# 二进制 AXML 先解码；不要把十六进制 AndroidManifest 当文本分析
androguard axml -i base.apk -o static/AndroidManifest.xml

# 自动生成组件候选、scheme/host、permission、方法/类型/字符串引用
node <skill-repo>\bin\app-static-audit.mjs --apk base.apk --out <任务名>_dig\static
```

脚本参数、依赖、分组、输出和状态见 `mobile-client-advanced-test.md` §14；输出须用新/空目录。`indexed` 只代表索引成功，不代表完整源码审计或漏洞复现。

把组件分成四类，结合外部输入可达性安排审计顺序；目标代码与第三方推送/支付/媒体 SDK 都在范围内。第三方实现同样要追调用链、版本和危险处理点，不能只做依赖登记：

| 类别 | 静态检查 | 关键 sink |
|---|---|---|
| **Provider** | `exported`、`readPermission/writePermission`、authority、`query/insert/update/delete/call`、URI matcher | 文件/数据库/设备状态、Bundle 方法、selection/路径拼接 |
| **Service/Binder** | `onBind/onStartCommand/onTransact`、自定义 permission、Binder calling UID/签名校验 | 控制设备、读写账号/家庭、跨进程调用、Intent 参数 |
| **Activity/Receiver** | exported、intent-filter、scheme/host/path、`getIntent`/`onNewIntent`/`onReceive` | 深链、嵌套 Intent、WebView、跳转到内部页、广播触发写操作 |
| **WebView/插件/动态加载** | `loadUrl`、URL 白名单、JS bridge、`DexClassLoader`、插件入口、`System.loadLibrary` | 任意 URL、Cookie/token、文件域、反射/命令、native 加密/签名 |

### B. 做源码数据流，而不是只 grep 关键词

```bash
ascgo list base.apk com.target
ascgo getclass base.apk com.target.ExportedProvider -o static/classes/Provider.java
ascgo findrefs base.apk method getParcelableExtra --class android.content.Intent
ascgo findrefs base.apk method addJavascriptInterface --class android.webkit.WebView
ascgo findrefs base.apk method loadLibrary --class java.lang.System
ascgo findrefs base.apk type javax.crypto.Cipher
ascgo findrefs base.apk string /share/
```

每个候选类必须沿着这条链读：

```text
外部 Source（Intent/URI/Bundle/Provider/Binder/WebView）
→ 校验点（permission/UID/签名/登录态/白名单）
→ 业务传播（uid/homeId/did/shareId/token/file）
→ 敏感 Sink（设备控制/文件/数据库/WebView/网络/native）
→ 可达性与影响
```

### C. 静态结果的判定门

- `exported=true` **不是漏洞**：必须确认无有效 permission/签名校验，并且外部输入能到敏感 sink。
- 自定义 permission 要继续看 Manifest 的 `protectionLevel`，不能只看 permission 名称。
- Provider 的 `query/insert/update/delete` 为空不代表安全，也不能只凭 authority 报越权；继续审 `call()`、URI 路由和委托类。
- `loadUrl` 看到 URL 参数不等于 WebView 漏洞；必须确认来源、白名单、JS bridge、Cookie/file 域和深链是否能串起来。
- 密钥/签名函数只说明客户端可逆；只有能影响服务端鉴权、跨主体访问或敏感操作才进入报告。

### D. 静态审计产物

当前 App 至少保留：

```text
static/AndroidManifest.xml
static/static-audit.md
static/component-inventory.json
static/class-list.txt
static/refs/
static/classes/<重点类>.java
```

状态统一见 `mobile-client-advanced-test.md` §13：覆盖 `pending/testing/tested/blocked/not_applicable`、发现 `candidate/source-confirmed/reproduced/not_reproduced`、验证层级 `static/local_harness/device/backend` 分开记录。设备掉线或 capx 不通只阻断相关动态分支，不抹掉源码分析，也不把候选或工具失败写成已确认/已证伪。

## §2 抓包（只引，不重复）

明文流量 / 证书固定绕过 / 请求体二次加密 / 小程序 hook → **全走 `capx-capture-guide.md`**（capx MITM + Frida 拿 TLS 明文 + wxhook 抓小程序，capx 走 skill 见 `skills/capx/SKILL.md`）。抓到的运行态请求与 §1 逆出的 path **合并进本站接口清单**（`dig-scope` §4.2），之后按 Web/API 打。

## §2.1 动态业务闭环（与源码/组件线并行）

每个新功能先按 [业务理解规则](../../../rules/business-feature-analysis.md) 由模型分析业务目的、角色/对象、实现线索和状态约束，再选具体假设与观测方式；事实、推测、未知分开。下列操作所得证据持续修正功能模型，本地组件与 Native 分支使用对应消费者证据，不强套后端调用链。

**抓包不是 App 审计的唯一入口或交卷条件。** HTTP 业务线用真实功能、请求和状态差分闭环；组件线用普通调用者 PoC 和权限对照；Native/媒体线用源码/反汇编、输入样本、崩溃归因与回归；白盒线用完整数据流及可执行测试。静态字符串匹配不等于源码审计。下面是 HTTP 业务线的闭环，不强制套到所有分支：

```text
功能操作 → 真实请求/响应 → 静态类/方法映射 → 对象关系 → A/B 或未登录差分
→ 影响确认 → 自有对象清理 → case 卡片/报告
```

### 三层动态能力

| 层 | 必须拿到的证据 | 什么时候下沉 |
|---|---|---|
| **UI/状态机** | 页面动作、功能前置条件、创建出的 `uid/homeId/did/shareId` 等对象 | 每个高价值功能至少走一遍真实主流程 |
| **L7 抓包/重放** | Host、Path、Method、Cookie/Token、签名、请求体、响应差异 | 先用 capx；一次操作对应一组原始报文 |
| **运行时 Hook** | 加密前请求、签名输入/输出、native 参数、pinning/反调试阻断点 | 抓不到明文、请求体二次加密、native 签名或加固时才用 |

### 开始前的测试夹具

跨账号/角色验证准备自有或明确授权的 A/B 身份、独立对象和角色基线；已授权分享本就可访问，不当作越权对照。未授权访问、局部组件、离线解析等并非必须双账号：按威胁模型选择匿名调用者、普通签名测试 App、测试文件或本地 harness。缺第二身份只阻断需要它的越权分支；“自己能读自己”仍不能证明越权。

### 一功能一流量

抓包启动后，一次只操作一个功能：打开家庭/列表、查看详情、分享、邀请、接受、撤销、导出、日志、摄像头或相册。每次保存**动作 → 请求 → 响应 → 对象 ID**的对应关系；不要先把 APK 字符串表当成接口清单，也不要对所有 path 盲猜。

### A/B 差分矩阵

对每个真实请求按下列顺序验证，每次只改一个对象字段：

```text
无会话 → A 读 A 对象 → A 读 B 对象 → B 读 B 对象 → B 读 A 对象
管理员 A → 普通成员 B；自有对象 → 自有测试对象的另一归属
```

字段名不是白名单：拆解 path、query、headers、cookies、body、form、JSON、multipart、数组/嵌套对象、字段名/键名、版本参数和响应带出的对象。单变量对照用于归因，再测试有依据的组合与状态变化。读写均覆盖；用可逆测试对象、最小必要数据证明影响并保存恢复证据，不以“只发一包/只读”替代覆盖。

### case 卡片（每个功能一张）

```text
case_id / 功能 / A动作 / B动作
请求：host path method + 鉴权/签名/加密形态
对象：uid homeId did shareId 等归属
基线：A 对 A、B 对 B 的响应
变体：A 对 B、B 对 A、无会话、角色变化
结果：状态码之外的字段/数据差异
影响：跨用户/跨家庭/垂直提权/敏感操作
清理：新增对象删除、修改字段恢复、证据文件路径
coverage_status：pending / testing / tested / blocked / not_applicable（原因）
finding_status：candidate / source-confirmed / reproduced / not_reproduced
validation_level：static / local_harness / device / backend
```

### App 交卷闸

只发现字符串/path、返回 200、拿到 Token、绕过 pinning 都不能单独证明越权/RCE。HTTP 分支附报文与对象差分；组件分支附普通调用者身份、调用/响应和状态变化；离线解析分支附输入哈希、函数/模块、调试栈或测试结果。完整白盒证据可给出源码层结论，须区分“已证实根因”和“目标环境可利用性待验证”。缺设备/样本/账号记 blocked 及原因，不写 N/A 或已证伪。

## §3 App 本体漏洞矩阵

下表是候选检查入口，不是“出现配置即有洞”。ADB/shell/root/Hook 仅用于诊断，不能冒充普通第三方 App 或远端输入的权限；IPC 结论用普通签名测试调用者复核。备份、剪贴板、存储、TLS 等结合目标 OS/SDK、可达路径和实际数据影响判断；缺少某防护配置或拿到本机诊断数据，不自动等于泄露/接管。

| 面 | 怎么测（无害验证） | 出洞点 |
|---|---|---|
| **exported 组件** | `drozer` 或 `am` 未授权拉起导出组件：`adb shell am start -n com.t/.SecretActivity`；带 extra 触发内部逻辑 | 绕登录进内部页 / 未授权调敏感 Service / 广播伪造 |
| **ContentProvider** | 导出 Provider 直查/注入/穿越：`adb shell content query --uri content://com.t.provider/users`；`../` 试穿越；`'` 试 SQL 注入 | 任意文件读写、SQL 注入拖库、越权读 |
| **WebView** | 逆出 `addJavascriptInterface`(JS 调 Java→RCE)、`setJavaScriptEnabled`+`setAllowFileAccess`/`UniversalAccessFromFileURLs`、加载外部 URL 的入口 | JS 桥 RCE、file 域读本地文件、任意 URL 加载 |
| **deeplink / scheme** | Manifest 抽 scheme，构造恶意链让 App 打开：`adb shell am start -a android.intent.action.VIEW -d "target://webview?url=https://evil"` | WebView 载任意 URL、参数注入、intent 重定向到内部组件 |
| **本地存储** | 测自己号后 pull：`SharedPreferences`(xml)、`databases/*.db`、外部存储、`logcat` 看明文 token/身份证/密码 | 明文敏感、token 落地、日志泄露 |
| **硬编码密钥** | §1 grep 出的 AK/SK/apikey → §4 落地 | 云桶接管、第三方接口盗用、签名伪造 |
| **传输安全** | 抓包看有无 pinning；`network_security_config` 是否允许用户 CA / 明文 | 无 pinning → 中间人；明文 → 嗅探 |
| **allowBackup** | `adb backup -f a.ab com.t.app` → 解包看数据落地 | 免 Root 提取 App 私有数据 |
| **Root/调试检测** | `objection -g com.t explore` 后 `android root disable` 绕过再动态测 | 仅测试阻碍，绕过即可，本身不算高危 |

### §3.1 第三方 SDK / 云配置密钥面（逆料回 Web 的高频出货点）

国内 App 把第三方 SDK 的**服务端密钥**打进客户端是高发错误，逆出即可接管 / 滥用后端。`ascgo findrefs base.apk string <特征串>` 或对产物 `rg` 抽，命中即按 `info-leak-test.md` + 下表落地：

| SDK / 配置 | 特征串（搜这个） | 逆出能干嘛（**无害验证**） |
|---|---|---|
| **推送 masterSecret**（友盟 U-Push / 极光 JPush / 个推 GeTui） | `masterSecret` / `appMasterSecret` / `JPUSH` / `GETUI` / `Umeng` | 服务端密钥打进客户端 = 可调 REST 推送 API **向全量用户任意推送**（钓鱼/骚扰）。只调**查询类**（极光 `push/validate`、查 devices）证密钥有效，**不真发** |
| **IM/云 SDK**（融云 / 环信 / 腾讯 IM） | `RongCloud` / `app_key` `app_secret` / `easemob` / `SDKAppID` | App Key+Secret 可**生成 token 冒充任意用户** / 查会话。只签自己 uid 的 token 证明即停 |
| **Firebase**（出海 App 高发） | `google-services.json` / `AIza`（api_key 前缀）/ `firebaseio.com` / `firebasestorage` | 开放 Realtime DB 匿名读 `https://<proj>.firebaseio.com/.json`、开放 Storage bucket、Firestore 规则松。匿名 GET 一条证明，不导全库 |
| **云厂商 AK/SK** | `LTAI`(阿里) / `AKID`(腾讯) / `AKIA`(AWS) | IAM identity/实际资源动作范围→见 §4；列桶/对象不等于接管，公开查询与非公开读写分开 |
| **微信/QQ/支付** | `appSecret` / `wx` appid+secret / 支付宝 `alipay` `private_key` | 微信 appSecret→换 `access_token` 调服务端接口；支付宝私钥打进包→可伪造支付/回调（高危）。只读验证一个接口即停 |
| **短信/推送/监控** | 阿里云短信 AK / 容联云 / `Bugly` / `sentry` DSN | 短信平台 AK 可**盗发短信（资损）**；DSN 可写事件。只证密钥有效，不批量发 |
| **地图/其它 key** | `AMap`/高德 / `baidu` map key / `GOOGLE_API_KEY` | 配额盗用（低危），key 绑域名信息可记信息泄露 |

**无害红线（SDK 密钥）**：密钥有效性一律用**只读 / 查询 / 推给自己测试设备**证明——**不群发推送、不盗发短信、不真扣费、不导全库**；密钥打码写报告、不入 git（§0）。

### §3.2 Native / .so 层（加密 / 签名 / 密钥沉在 native，Java 层逆不到时下沉）

当 sign 签名、请求体加密、密钥派生、SSL pinning、VMP 在 native `.so` 里，Java 反编译看不到逻辑，下沉到 native：

1. **定位**：解包 `lib/<abi>/*.so`（优先 `arm64-v8a`）；`ascgo`/jadx 里找 `System.loadLibrary("xxx")` + `native` 方法声明 → 对应 JNI 函数 `Java_com_t_Xxx_sign`。
2. **静态**：`nm -D libxxx.so` / `readelf -s` 看导出符号；Ghidra（免费）/ IDA / radare2 反汇编读算法。JNI 命名规则让 `sign`/`encrypt` 类函数好定位。
3. **动态 Frida hook**：Frida 17+ 使用模块实例 API；先确认 Java native 声明、动态注册和 JNI/C ABI。完整范例与版本条件见 `frida-hook-guide.md` §4。JNI `jstring`/`jbyteArray` 是对象引用，不得直接 `readCString()`；只有已确认的 C `char*`、非空和有长度/生命周期依据时才读字节。
4. **脱壳**：native 壳 / 抽取式加固 → 内存 dump（frida-dexdump 见 §1；so 可用 frida 内存搜 / dump）。

**产出落地**：拿到 sign 算法 / 盐 / 密钥 → 回 Web 端**伪造签名**，打被「参数加密 / 验签」挡住的接口（呼应 §4 主线 A「签名盐」）；native 里硬编码的 AK / API key 同 §3.1。
**无害红线**：仅在**自己设备 + 自己账号**上 hook，拿到算法与密钥证明即停，不重放攻击他人流量。

### §3.3 组件间通信劫持（Intent 重定向 / PendingIntent 劫持 / task 劫持）

exported 与否之外，**组件怎么处理收到的 Intent** 是另一层面——它可能替攻击者的三方 App 干活（confused deputy，借被攻击 App 的身份与权限）：

| 子面 | 逆向定位（搜什么） | 怎么打（无害验证） |
|---|---|---|
| **Intent 重定向**（confused deputy） | exported 组件里 `getParcelableExtra(...)`/`getIntent().getExtras()` 取出**嵌套 Intent**，或 `Intent.parseUri()` 解析外部字符串，不校验就 `startActivity`/`startService`/`sendBroadcast` | 三方 App 把嵌套 Intent 指向目标的**非导出内部组件**，借目标身份+权限拉起（进内部页 / 调受保护 Service / 让它带着目标 Cookie 访问内部 WebView）。ADB/shell 构造只作诊断；普通第三方 App 用同样嵌套消息、相同权限/UID 可达并触发受保护动作才证明该调用者边界，记录 OS/API 与实际 caller |
| **PendingIntent 劫持** | `PendingIntent.getActivity/getBroadcast/getService` 用**空隐式 base Intent** + 缺 `FLAG_IMMUTABLE`（targetSdk<31 默认可变）交给通知 / AlarmManager / 桌面组件 / 三方 SDK | 拿到可变 PendingIntent 后 `fillIn()` 补全组件与 extra，以**原 App 身份**发内部广播 / 起内部服务 / 访问 signature 权限组件。证明能改写目标即停 |
| **task 劫持 / StrandHogg** | Manifest 主 Activity 留默认 `taskAffinity`(=包名)、无 `taskAffinity=""`/`singleInstance`，或可被 `allowTaskReparenting` 重父 | 恶意 App 同 `taskAffinity` 劫持任务栈，钓鱼页覆盖到目标之上骗密码。偏 UI 钓鱼，**SRC 收不收看厂商**，先记面 |

**无害红线**：用自己的 PoC 调用 / `am` 命令证明「能拉起本不该拉起的组件」「能改写 PendingIntent 目标」即停，**不触碰真实用户、不做钓鱼投放**。

### §3.4 WebView 深链组合链（deeplink → 白名单绕过 → JS 桥 / file 域 / token 外带）

§3 表里的 `deeplink` 与 `WebView` 单看常判低危，**串成链**才是 App 本体高危出货点：

1. **入口**：exported 的 WebView 承载页从 deeplink/scheme 取 URL 直接 `loadUrl`（`target://web?url=` / `https://h5.t.com/jump?url=`），白名单缺失或可绕。
2. **白名单绕过**（能不能打通的关键，逐个试）：`url=//evil.com`、`https://good.com.evil.com`（后缀混淆）、`https://good.com@evil.com`（userinfo）、`https://evil.com\@good.com`（`\` 被规范化）、`#`/`?` 截断、大小写、`javascript:`、二次编码、拿下一个 `*.good.com` 子域直接过白名单。
3. **汇聚到三个高危点之一**：
   - **JS 桥**：`addJavascriptInterface` 暴露的 `@JavascriptInterface` 方法（`getToken`/`getUserInfo`/`callNative`/`jsbridge`）——载入的 evil 页直接调，偷 token / 调 native 能力；方法内含反射或命令执行 → RCE。**API<17 全方法暴露**，`getClass().forName(...)` 反射链直接 RCE。
   - **file 域读本地**：`setAllowFileAccess(true)` + `setAllowUniversalAccessFromFileURLs(true)` → 载 `file:///data/data/com.t/...` 读 App 私有文件（token/db），或 file 域 `fetch` 把私有数据带到远程。
   - **token 外带**：外域页面通常只能读自己的 origin 存储；须有目标同源脚本执行、JS 桥交付 token、错误导航注入或隔离突破等具体链，再验证自有 token 外发，不能由加载外域页直接推出读取原域 Cookie/localStorage。
4. **无害验证**：自己 host 一个只读回显页，证明「deeplink 能让 WebView 载入外部页」+「能调到 JS 桥拿到**自己账号**的 token / 读到自己 App 的文件」即停，截图取证，不碰他人数据。

**产出回 Web**：JS 桥拿到的 token / 接口，并进本站清单按越权打（主线 A）。

### §3.5 本地认证 / 客户端信任绕过（服务端把该自己做的判断交给了客户端）

客户端替服务端做了安全决定，改包 / hook 返回值即绕；**真正出货的是服务端也跟着信**：

| 面 | 怎么绕 | 定性 |
|---|---|---|
| **本地生物 / 手势 / PIN** | 指纹 / faceID / 手势「通过」只在本地 `onAuthenticationSucceeded` setResult、无服务端 challenge 绑定 → Frida hook `BiometricPrompt`/回调直接过；本地比对 PIN（明文 / 弱哈希）改包绕 | 纯客户端锁=低危；若解锁后**直接放行服务端敏感操作**才升级 |
| **root/frida/模拟器检测** | 检测到就退出 → Frida hook `RootBeer.isRooted`/`Debug.isDebuggerConnected`/包名文件检测返回值绕过 | **本身不算洞**，是动态测试前置；意义在暴露「服务端不复核环境」 |
| **服务端采信客户端身份布尔**（★真正的洞） | 请求带 `isVip=1`/`isRealName=true`/`role=admin`/`isPaid=1`/`level=99`，服务端直接采信 | 改流量即提权 / 免费开通——**回 Web 高频出货**，并进 `idor`/`logic` 打 |
| **客户端本地状态** | SharedPreferences/db 存 `is_login`/`is_vip`/试用到期，改文件（配 §3 allowBackup/root）绕客户端限制 | 只绕客户端=低危，除非该状态回传驱动服务端发数据 |

SSL pinning 也是客户端信任，但**绕过手法归 `capx-capture-guide.md`**，本节只管「绕过之后服务端信不信」。

**无害红线**：hook / 改包只在**自己设备 + 自己账号**；服务端信任类只改自己请求的布尔看是否提权，**提权成功即证即停，不真享受付费权益 / 不批量 / 不真资损**（呼应 §0 与 0 元购红线）。

### §3.6 存储侧信道（剪贴板 / ECB 弱加密 / 截屏残留 / 缓存）

不落在接口和密钥上、但能被同设备恶意 App 或物理接触方拿到敏感数据的旁路。**多为中低危（需本地 / 同设备 / 物理接触），SRC 收不收看厂商**；命中「明文凭证 + 硬编码 key」可升级：

| 面 | 逆向 / 动态定位 | 出洞点（无害验证） |
|---|---|---|
| **剪贴板泄露** | 搜 `ClipboardManager` / `setPrimaryClip` / `getPrimaryClip`；hook 看写入内容 | App 把密码 / token / 卡号 / 身份证写进**系统剪贴板**，记录 OS/API、前后台、焦点、输入法/权限身份；Android 10 起后台非默认输入法读取受限，Android 12 的提示是另一机制。自有普通调用者实际读到不应得到的 canary 才证明该边界，不以 root/ADB 读到替代 |
| **ECB 弱加密** | 搜 `Cipher.getInstance("AES")`（无模式=默认 ECB）/ `"AES/ECB/..."`；配 §3.2 硬编码 key/IV | AES-ECB 相同明文块→相同密文块，泄露数据模式 / 可块级剪切重排绕校验；ECB + 硬编码 key = 本地密文可离线解。解自己数据证明即停 |
| **截屏 / 后台快照残留** | 敏感 Activity 有无 `getWindow().setFlags(FLAG_SECURE)` | 无 `FLAG_SECURE` → 切后台被系统缓存进 Recent 任务缩略图（留 token / 余额 / 身份证）、可被截屏 / 录屏。截自己页看残留即证 |
| **缓存 / 键盘 / WebView** | `getExternalCacheDir`、WebView 缓存 + `setDomStorageEnabled`、密码框未禁第三方输入法 | 敏感数据落外部缓存（免 Root 读）、WebView localStorage 存 token、密码走第三方输入法（键盘缓存 / 上云）。读到明文即证 |

**无害红线**：只在**自己设备 + 自己账号**验证残留 / 可读，读到即截图取证，不碰他人数据、不针对真实用户投放读取 App。

### §3.7 VoIP / RTC / 媒体解析 / 零点击链

来电、推送、未接听前信令、音视频 codec、附件预览和 native parser 可能在 UI 交互前执行，单纯抓业务 HTTP 不覆盖这条线。识别 `SIP/SDP/ICE/STUN/TURN/RTP/RTCP/WebRTC/Opus/AAC/AMR/H264/HEVC/FFmpeg/MediaCodec`、来电 `Service/Receiver`、full-screen `PendingIntent`、自动缩略图/预览后，转 `mobile-voip-media-test.md`：先静态做 **push→信令→JNI/native parser→敏感 sink** 数据流，再用自有 A/B 账号做一次“不接听”时间线验证。内存安全只在本地 harness/测试构建做 bounded fuzz 或 ASan/HWASan；崩溃是候选证据，不把它直接写成 RCE，更不做真实联系人传播。

## §4 SRC 落地（定优先级）

**主线 A — 逆料回 Web（第一出货，最稳）**：
- §1 抽出的**接口 path** → 并进本站清单，当未授权/越权/注入打（`idor-test`/`injection-test`）。App 里的接口常比 Web 端**多且旧**（内部/测试/老网关），越权未授权高发。
- **硬编码 AK/SK**（阿里 `LTAI` / 腾讯 `AKID` / AWS `AKIA`）→ 官方 CLI **只读**验证：记录真实 IAM identity、资源/动作授权、策略与凭据来源；列桶/公开对象仅证明相应查询，不等于读受保护内容、写删或接管。分别确认不应拥有的非公开读取/动作，再按已证实范围成稿（不删不传）。
- **appId / 网关 / 签名盐** → 解决 Web 端「参数加密打不动」，回去打被加密挡住的接口。

**辅线 B — App 本体高危**：WebView `addJavascriptInterface` RCE、exported 组件提权/绕认证、ContentProvider 任意文件读写、**deeplink→WebView JS 桥组合链（§3.4）、Intent 重定向 / PendingIntent 劫持（§3.3）、服务端采信客户端身份布尔→回 Web 提权（§3.5）**、SSL pinning 缺失只记该控制状态；仍需真实攻击者权限、TLS 校验/敏感数据与实际影响链。上述发现逐项依据调用者边界和结果判据，不能统一“命中即高危”。

**App 闭环证据门槛**：按 §1.1/§2.1 与 `mobile-client-advanced-test.md` §13 分支收集证据。源码、组件、Native、业务各自留结论；抓包和 A/B 仅对相关分支适用。设备或抓包阻断不等于 App 无洞，也不取消其它分析；工具输出的候选数量不等于已测功能数或漏洞数。

## §5 iOS（优先级仍排 Android + 小程序之后，但主线 A 一样成立）

国内 SRC 目标 iOS 占比低，常被整个跳过；但「逆料回 Web」（主线 A）在 iOS 一样成立，值得抽一遍接口 / 密钥：

1. **砸壳 + 头文件**：越狱机 `frida-ios-dump` / `dumpdecrypted` 砸壳拿解密 `.app` → `class-dump` / Hopper / IDA 导 Objective-C 头，Swift 用 `swift-demangle` 还原符号。Mach-O 里 `strings` + `rg` 抽 host / AK / path，同 §1 主线 A。
2. **动态**：`frida` / `objection -g <bundleid> explore`——hook OC 方法（`ObjC.classes` + `Interceptor`）、绕越狱检测（`ios jailbreak disable`）、绕 pinning（`ios sslpinning disable`，抓包仍归 `capx-capture-guide.md`）、dump keychain（`ios keychain dump`）；方法论见 `frida-hook-guide.md`。
3. **本体面对照 Android**：
   - `Info.plist`：`CFBundleURLSchemes`（scheme 劫持 / deeplink 入口，组合链同 §3.4）、`NSAppTransportSecurity`（ATS 关 = 允许明文）。
   - **keychain**：越狱机可 dump，看有无明文 token / 密码、`kSecAttrAccessible` 是否过松（`AfterFirstUnlock` 类锁屏后仍可读）。
   - **WKWebView + `WKScriptMessageHandler`**：等价 Android JS 桥，deeplink → 载任意页 → 调 message handler，组合链同 §3.4。**Universal Links** 白名单绕过同理。
   - **本地存储 / 侧信道**：`NSUserDefaults`（plist 明文）、`.sqlite`、剪贴板 `UIPasteboard`（同 §3.6）、越狱检测客户端做决定（同 §3.5，hook 绕）。
4. **落地**：逆出接口 / keychain 明文凭证 → 回 Web 打（主线 A）；Keychain/桥/URL scheme 按真实调用者与具体越界成稿；越狱/root/调试器 dump 只是诊断能力，正常 Keychain 读取不直接证明普通 App/远程输入可得 token。

## §6 工具箱

`ascgo`（命令行反编译 dex/apk 出 Java 源，首选，见 `ascgo-decompile-guide.md`）、`jadx` / `apktool`（图形 / smali+Manifest）、`dex2jar`、`frida` + `objection`（动态 Hook / 绕 pinning / 绕 Root，**方法论见 `frida-hook-guide.md`**）、`frida-dexdump`（脱壳）、`drozer`（组件）、`MobSF`（静态一键扫）、`adb`（拉包/组件/backup/logcat）；iOS `frida-ios-dump` + `class-dump`。抓包 `capx`。

## §7 落地引哪篇

- 反编译 dex/apk 出 Java 源、抽密钥/接口 → `ascgo-decompile-guide.md`
- 动态 Hook 方法论（Frida/objection：hook Java·native、绕检测、主动调用当签名机、脱壳）→ `frida-hook-guide.md`
- 抓包（pinning 绕过 / 小程序）→ `capx-capture-guide.md`
- 小程序（wxapkg 解包 / 云开发 CloudBase 未授权 / 云 DB 越权）→ `mini-program-test.md`
- BLE/Wi‑Fi 配网、IoT 家庭/设备分享、Binder/OpenAPI、插件/热更新、Push/锁屏后台、QR/NFC/USB、RN/Hermes/Unity、文件恢复、认证迁移、支付收据、系统能力、iOS Extension → `mobile-client-advanced-test.md`
- 逆出接口回 Web → `idor-test.md` / `injection-test.md` / `ssrf-test.md` / `oauth-jwt-test.md`
- 逆出组件指纹 / 框架 → `component-nday-test.md`
- 硬编码密钥泄露归类 → `info-leak-test.md`
- 成稿判据 → `rules/vuln-report-format.md`

边界依据：[Android 10 剪贴板限制](https://developer.android.com/about/versions/10/privacy/changes#clipboard-data)、[Web Storage 同源](https://html.spec.whatwg.org/multipage/webstorage.html)。诊断权限、漏洞调用者与已证实/附条件影响独立记录。
