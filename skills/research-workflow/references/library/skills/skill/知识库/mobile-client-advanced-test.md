> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 移动客户端高级功能攻击面（IoT / IPC / 插件 / 系统能力 / 支付 / iOS）

> **定位**：本篇补齐普通 App 逆向之外的功能级攻击面。它覆盖 BLE/Wi‑Fi 配网、IoT 家庭与设备分享、App-to-App/Binder/OpenAPI、插件和热更新、Push/锁屏后台动作、QR/NFC/USB、RN/Hermes/Unity Bridge、文件导入/备份、认证迁移、支付收据、Android 系统能力和 iOS 扩展生态。
>
> **与其他篇的分工**：接口越权回 `idor-test.md`；WebView/Intent/Native 基础回 `mobile-app-test.md`；VoIP/codec/来电零点击回 `mobile-voip-media-test.md`；抓包回 `capx-capture-guide.md`。本篇负责**识别功能 → 还原状态机/信任边界 → 找静态 Source→Sink → 用自有夹具验证**。

## §0 总原则与状态

```text
功能入口 → 状态机/对象图 → 不可信 Source → 校验点 → 敏感 Sink
→ 适用的身份/状态/样本对照 → 可逆证据 → 清理与修复回归
```

- `exported=true`、BLE 能扫描、能读设备 ID、能拿到 QR 内容、客户端有 `isAdmin`、发现一个插件包，都只是 `candidate`。
- 区分权限缺失、内存安全、完整性与隐私问题；按实际根因、触发条件和影响定性，不把所有漏洞收窄成鉴权缺失。
- 所有验证只使用自有账号、家庭、设备、支付沙箱、测试文件和测试卡；不连接邻居设备、不读他人 NFC/蓝牙、不发真实短信/推送、不扣真实款。
- 写操作先创建自己可删除的对象；改绑、改角色、改支付状态必须保存原值并立即恢复。

**执行分支**：静态/本地解析无需抓包、手机或第二账号；IPC 需普通签名测试调用者；业务越权需可区分的身份/对象。缺少某分支条件时标 blocked，继续其它分支。HTTP 证据、组件调用、离线输入与调试栈、白盒测试都可用于各自结论；不强制所有发现产生 HTTP 流量。

**覆盖不缩水**：每个功能按身份×对象×操作×生命周期展开读、写、撤销、重放和有依据的组合。报文遍历 path/query/headers/cookies/body/form/JSON/multipart/数组/嵌套对象/键名/版本参数/响应带出的字段；非 HTTP 输入同步记录 Intent extras、Binder 方法与 Parcel、URI、GATT characteristic、TLV 和文件字段。最小伤害约束影响，不等于 GET-only、单参数或单 payload 测试。

**可重复验证记录**：先采正常样本和拒绝基线；一次改变一个条件定位根因，再覆盖组合、并发或生命周期分支。保存版本/OS/SDK/ABI、调用者身份、数据来源、预期/实际、修复前后和恢复结果。不可逆操作（设备重置、刷固件、真支付等）须另行确认，不作为自动步骤。

## §1 BLE / Wi‑Fi 配网 / 局域网协议

### 1.1 识别入口

静态搜：

```text
BluetoothAdapter / BluetoothGatt / BluetoothGattCallback
ScanCallback / connectGatt / writeCharacteristic / readCharacteristic
WifiManager / WifiNetworkSpecifier / SoftApConfiguration / MulticastLock
Provision / SmartConfig / Kuailian / bindkey / verifyQrcode / QR
UDP/TCP/HTTP local / mDNS / SSDP / zeroconf / 192.168.x.x / 10.x.x.x
```

功能分层：

| 层 | 输入 | 要审的边界 |
|---|---|---|
| 扫描/发现 | BLE 广播、MAC、设备 UID、局域网地址 | 是否泄露唯一标识；是否把广播当作已认证 |
| 配网 | SSID、密码、二维码、bindkey、nonce | 是否加密、一次性、过期、绑定设备和账号 |
| 本地控制 | BLE characteristic、UDP/TCP、HTTP JSON/Protobuf | 每条控制命令是否验会话/配对状态/设备归属 |
| 云端绑定 | `uid/homeId/did/ownerId/shareId` | 账号、家庭、设备三者是否同时校验 |

### 1.2 安全验证

用授权测试设备 D 和 A/B 账号按实际功能建立基线（重置分支仅在可恢复且另行确认后运行）：

```text
A 配网 D → A 控制 D
B 未绑定 → B 控制 D
A 分享 D 给 B → B 控制被分享能力
A 撤销分享 → B 再次控制 D
设备重置/重新配网 → 旧 bindkey/token 是否仍有效
```

观察 nonce 重放、旧二维码、旧凭证、改对象归属和解绑后旧会话；记录 GATT service/characteristic UUID、权限、配对状态、协议字段及固件版本。BLE 链路加密/配对不替代业务授权。每个成立的影响用可逆测试对象最小取证，其它适用分支仍完成或记录阻断原因。

**假点**：只发现设备、只读公开型号、只能控制自己刚配网的设备、设备处于物理配对模式不等于云端越权。

## §2 IoT 家庭、成员、设备分享与控制状态机

### 2.1 对象图

```text
账号 A / 账号 B
家庭 H / 房间 R
设备 D / 子设备 SD
邀请 inviteId / 分享 shareId / 角色 owner-admin-member-guest
设备凭证 token / bindkey / localKey / cloudToken
```

优先读实现和真实请求中的：`homeId`、`did`、`uid`、`ownerId`、`roomId`、`shareId`、`permitLevel`、`role`、`canControl`。

### 2.2 差分矩阵

| 场景 | 预期 | 重点看 |
|---|---|---|
| A 读/控 A 的 D | 成功 | 基线 |
| B 读/控 A 的 D（未分享） | 拒绝 | 水平越权 |
| B 接受分享后 | 只获得授权能力 | 角色边界 |
| A 撤销后 B 再操作 | 拒绝 | 撤销是否即时 |
| 改 `homeId` 但保留 A token | 只能 A 家庭 | 多租户隔离 |
| 改 `did`/`ownerId`/`shareId` | 只能归属对象 | 对象绑定 |
| 低权限成员调用管理员 API | 拒绝 | 垂直越权 |

不要用真实家庭或真实摄像头做删除/解绑验证。先新增自己的测试分享，确认后只删除自己新增的分享。

## §3 App-to-App / Binder / OpenAPI

### 3.1 静态检查

```text
exported Activity/Service/Receiver/Provider
android:permission / protectionLevel
Binder / AIDL / onTransact / getCallingUid / getCallingPackage
Messenger / ResultReceiver / PendingIntent
OpenApiReceiver / OpenApiService / account exchange / app-to-app consent
```

数据流：

```text
外部 Intent/Bundle/Binder transaction
→ caller UID/package/signature 校验
→ method/URI/extra 路由
→ 设备控制、账号交换、Token、文件或 WebView
```

### 3.2 验证边界

在自有设备上验证：

- 用独立普通签名、无目标特权的测试 App 覆盖读写入口；ADB shell/root 只作诊断，不当作普通 App 权限证据；
- 自定义 permission 是否为 `signature`/`privileged`，而不是仅凭名称信任；
- `getCallingUid()` 是否在实际敏感分支执行；
- `Intent` 中的目标组件、账号、设备 ID 是否由服务端/系统重新绑定；
- OpenAPI 的 appId、包名、签名、nonce 是否可被调用方替换。

只读调用可证明“可达”；涉及控制、换绑、账号交换时只使用自己的测试对象，成功后立即回滚。

追到实际业务实现与异步任务中的授权点，不止 `onBind()`：调用者身份可能跨线程或在 `clearCallingIdentity()` 后变化。包名/extra 是可控输入，不能替代 UID 与签名检查；组件缺显式 permission 也不代表内部无校验。

## §4 插件、热更新与动态代码加载

### 4.1 识别

```text
DexClassLoader / PathClassLoader / InMemoryDexClassLoader
SplitInstallManager / DynamicFeature / plugin / bundle / .dat / .dex / .so
React Native bundle / Hermes bytecode / JS bundle / OTA / patch / update
```

### 4.2 审计链

```text
下载地址/本地缓存/分享文件
→ 解压/解密/校验签名与版本
→ 写入可被其他进程或外部文件替换的位置
→ ClassLoader / native loader
→ 插件导出的 Service/Bridge/Provider
```

检查：签名是否验证整个包、版本/回滚是否受限、下载是否走 HTTPS、缓存是否可被外部写入、插件权限是否超过宿主预期、更新失败是否加载旧的未校验文件。只做静态验证和自有测试插件/测试构建，不制作恶意上架包、不分发重打包 App。

## §5 Push、通知、锁屏与后台动作

覆盖：

```text
FCM/MiPush/JPush/厂商 Push
onMessage/onReceive/通知 action/full-screen Intent
PendingIntent/锁屏通知/后台 Service/WorkManager/AlarmManager
```

审计问题：

1. Push payload 是否能直接决定账号、设备、深链或本地文件；
2. sender/appId/签名/nonce/过期时间是否服务端校验；
3. 锁屏通知是否泄露消息、验证码、设备名或控制参数；
4. `PendingIntent` 是否 `FLAG_IMMUTABLE`，Intent 是否显式；
5. 无用户点击时是否会执行敏感写操作、自动拨号、自动发送或自动加入；
6. Push token 是否绑定账号/设备，换绑后旧 token 是否失效。

在测试设备/厂商测试通道覆盖前台、后台、锁屏及重装/换绑等适用状态；记录 payload、接收组件、notification action 和状态变化，不群发、不触达真实联系人。可变 PendingIntent 或后台通知本身不是漏洞，需证明不受信任持有者能改变敏感操作或越过预期边界。

## §6 QR / NFC / USB / 外部硬件入口

### 6.1 QR / 条码

搜 `ScanBarcodeActivity`、`NfcAdapter`、`NDEF`、`USB_DEVICE_ATTACHED`、`UsbManager`。测试自有二维码的：

```text
过期/重复/改一个字段/换设备 ID/换回调 URL/换 bindkey
```

检查签名、有效期、设备归属、是否自动打开外链或直接登录。不要扫描他人设备码或真实支付码。

### 6.2 NFC / USB

审 NDEF URI、厂商 TLV、USB accessory 命令、权限授予、文件导入、固件/配置解析。只使用自己的标签、开发板和测试固件；不把物理存在本身当认证结论。

## §7 React Native / Hermes / Unity / IL2CPP Bridge

### 7.1 入口

```text
libhermes.so / reactnativejni / RNCWebView / NativeModules
libil2cpp.so / UnityPlayerActivity / JNI_OnLoad
bundle.js / index.android.bundle / Hermes bytecode
```

### 7.2 静态与运行时

- 枚举 Native Module 方法、参数和权限；检查是否暴露 token、文件、设备控制、任意 URL、任意 Intent；
- 搜 bundle 中的 API host、签名盐、调试开关、远程 bundle 地址；
- 检查 Unity/IL2CPP 的 JNI/导出函数是否接受外部字符串、文件路径或 URL；
- 只在自己的设备上 Hook 方法入参/返回值，确认数据流，不制作可传播重打包包。

## §8 文件分享、外部导入、备份与恢复

覆盖：

```text
FileProvider / content:// / grantUriPermissions
ACTION_OPEN_DOCUMENT / ACTION_SEND / 外部缓存
zip/tar/7z 导入 / 配置导入 / 数据库恢复 / BackupAgent / allowBackup
```

检查 authority 路径、读写 URI grant、ClipData/持久授权、路径规范化、压缩包路径穿越、MIME 混淆、导入配置覆盖及备份恢复边界。读取用自有 canary 文件，写入用隔离可恢复目录的 canary 标记并清理，不能以只读验证代替写路径覆盖。`allowBackup` 需结合 OS/targetSdk/备份规则和实际恢复结果判断。

## §9 认证迁移、设备换绑与密钥存储

重点：

```text
AccountManager / Keystore / BiometricPrompt / QR 登录 / App-to-App SSO
设备迁移/换机/换绑/旧会话边界/Passkey/Keychain
```

A/B 用自有账号验证二维码一次性、换绑确认、挑战与账号/设备绑定、Keystore/Keychain 的访问与恢复边界。生物认证既可能保护本地密钥操作也可能参与服务端流程，不以“没有服务端 challenge”单独判洞。旧会话失效可先代码审计；保护用户现有不可恢复会话；独立可重新登录并恢复的自有测试身份可做注销/logout/revoke、刷新票/撤权后的旧凭据验证，保存旧票基线、影响范围、终态与恢复证据。缺受控条件仅阻断该动态分支。

## §10 移动支付、订阅和收据

识别 `BillingClient`、Google Play purchase token、MiPay/支付宝/微信支付 SDK、receipt、deep-link callback、订阅状态缓存。

审计：价格/商品/用户/订单是否服务端绑定；receipt 是否服务端验签、是否防重放；客户端 `isVip/isPaid/entitlement` 是否仅展示；回调 state/nonce 是否绑定原会话。只使用沙箱商品、测试订单和自己的账号，不做真实扣费或退款操作。

## §11 隐私与系统能力

按功能出现时检查：

```text
Camera/Microphone/Location/Contacts/CallLog/NotificationListener
Accessibility/Overlay/VPN/ScreenCapture/Clipboard/ExternalStorage
```

区分“申请了权限”和“越权使用”：必须证明无权限仍能读写、后台无用户动作持续采集、跨账号/跨应用读取，或敏感数据进入日志/剪贴板/截图。只用自己的数据和设备。

## §12 iOS 扩展生态

静态检查：

```text
Entitlements / App Groups / Keychain Access Groups
Share Extension / Action Extension / Document Provider
PushKit / CallKit / Universal Links / URL Schemes
ATS / App Attest / DeviceCheck / UIPasteboard
```

重点追 App 与 Extension 之间的共享容器、Keychain group、URL 回调、CallKit 来电信息、文档导入和 Universal Link 白名单。越狱动态 Hook 只在自有设备；没有 iOS 环境时完成静态审计并标记 `tooling-blocked`，不把 N/A 当安全结论。

使用签名后的 entitlements 与 provisioning 条件确认实际权限；同组共享本身不是越权。区分未受信任扩展输入、同团队合法共享、越狱诊断能力与普通 App 可利用性。Android APK 索引工具不等于实现了 IPA/Mach-O 分析。

## §13 统一 case 卡片

```text
case_id / 功能 / 平台 / 构建版本 / 入口组件 / 输入与产物哈希
Source：Intent/Push/BLE/QR/Binder/文件/支付/扩展
校验：permission/UID/签名/归属/nonce/版本/用户确认
Sink：设备控制/账号/Token/文件/codec/native/支付状态
A/B 或普通调用者/正常样本基线 / 变体 / 触发条件 / 实际影响
根因：文件/类/方法/行号或模块偏移；不把反编译伪代码当原始源码
复现：环境、调用身份、输入、步骤、预期与实际；PoC/样本文件引用
证据：静态类与行号、请求或 logcat、崩溃栈、截图
清理：删除自建对象、恢复字段/代理/Hook；不自动登出或吊销用户令牌
修复建议 / 修复版同输入回归 / 正常功能对照
coverage_status：pending / testing / tested / blocked / not_applicable（原因必填）
finding_status：candidate / source-confirmed / reproduced / not_reproduced
validation_level：static / local_harness / device / backend
```

`tested` 不等于有洞或永久安全；`source-confirmed` 需完整数据流/字节码依据；`reproduced` 必须标验证层级。仅有关键词命中、进程可见或 HTTP 200 留 candidate。静态测试被证实的根因与目标环境可利用性分开记录；缺样本/设备为 blocked，不是 not_applicable。

### 分支验收与修复回归

| 功能 | 最小可复现证据（非覆盖上限） | 修复核对 |
|---|---|---|
| §1 配网/本地协议 | 测试设备上正常与未授权命令的状态对照、凭证生命周期 | 配对与业务授权分层、绑定会话、重放保护 |
| §2 家庭/分享 | 独立家庭的身份×对象×角色×撤销差分 | 服务端统一归属检查、缓存授权失效 |
| §3 IPC/OpenAPI | 普通签名测试 App 的调用结果及实际敏感动作 | 敏感入口验证 UID/签名/能力令牌，跨线程保留调用身份 |
| §4 动态代码 | 测试构建接受/拒绝被改 canary 包、校验到加载的数据流 | 信任根/包完整性、版本策略、私有缓存与原子加载 |
| §5 Push/后台 | 受控 payload 与通知动作/锁屏状态的时间线 | 账号设备绑定、最小通知权限与 action 约束 |
| §6 外部硬件输入 | 自有 QR/NDEF/TLV 样本与解析/绑定结果 | 统一解码校验、用户意图确认、签名与一次性绑定 |
| §7 跨运行时 Bridge | 外部可控参数到 native 方法及实际权限影响 | 每个敏感桥方法验证来源和能力、禁用发布调试入口 |
| §8 文件/恢复 | canary URI/归档导致超出授权的读写及恢复证据 | 规范化目录边界、最小 URI grant、备份排除与恢复校验 |
| §9 身份迁移 | challenge/二维码/设备绑定对照；无登出破坏 | 凭证与主体绑定、一次性挑战、密钥访问策略 |
| §10 支付 | 沙箱收据在跨用户/订单/重复回调下的权益结果 | 后端验签并绑定商品/账号/环境、幂等权益记账 |
| §11 系统能力 | 普通权限上下文中的敏感访问/流出证据 | 最小权限、生命周期与用户意图约束、去除敏感残留 |
| §12 iOS 扩展 | 实际签名权限与扩展/主应用边界的对照 | 最小 access group、验证扩展输入与回调会话 |

## §14 自动索引接入（候选发现，不代替审计）

`bin/app/app-static-audit.mjs` 将 APK/已解码 Manifest 接到本篇功能路由：组件/权限/URI 清单 → 类名与方法/类型/字符串引用 → 功能候选 → §13 case。它不连接设备或网络，不执行 APK 代码；引用命中不自动升级为漏洞。

### 14.1 输入、依赖与运行

- Node.js、Python 3.9+；APK 自动解码另需 `androguard axml`，类清单和引用查询需 `ascgo`。脚本依赖同目录 `app-static-profiles.mjs` 与 `app-manifest-index.py`，发布时一起同步。
- `--manifest` 接受 **UTF-8 已解码 XML**，不接受二进制 AXML。只给 Manifest 时不跑引用查询，可加 `--class-list` 使用已有类名清单；无设备/Frida/capx 也能运行。
- 在任务目录执行，输入用绝对路径；`--out` 必须是**新目录或空目录**。续跑换新输出目录，旧证据与人工 case 保留，不覆盖上次结果。

```powershell
# 从既有任务目录运行；$repo 指当前框架根或源码仓库
$repo = 'E:\src-6k-skill\claude'
$apk = (Resolve-Path -LiteralPath '.\inputs\base.apk').Path
$out = Join-Path (Get-Location).Path ('static-' + (Get-Date -Format 'yyyyMMdd-HHmmss'))
node "$repo\bin\app-static-audit.mjs" --apk "$apk" --out "$out"

# 只有已解码 Manifest：不需要 androguard/ascgo/手机
node "$repo\bin\app-static-audit.mjs" --manifest '.\inputs\AndroidManifest.xml' --out '.\manifest-index'

# 独立输出用于定向检查；不是把整个 App 覆盖缩成这两组
node "$repo\bin\app-static-audit.mjs" --apk "$apk" --groups ipc-openapi,dynamic-code --timeout-ms 50000 --out '.\ipc-code-index'
node "$repo\bin\app-static-audit.mjs" --help
```

依赖未在 PATH 时用 `ASCGO`、`ANDROGUARD`、`APP_AUDIT_PYTHON` 指定**可执行文件路径**，不要拼接命令行参数。`--skip-refs` 仅跳过引用查询；APK 模式若没给 `--class-list`，仍会执行 `ascgo list`。`--apk` 与 `--manifest` 同给表示使用外部解码 XML，APK 仍用于 ZIP 元数据/引用，须自行确认两者来自同一构建。

每个子进程默认超时 50000 ms，`--timeout-ms` 范围 1000–60000；stdout/stderr 合计上限 32 MiB。超时、工具缺失或非零退出不能当作“零命中”；查对应日志，只重试受影响分支。

### 14.2 功能分组

默认保留基础查询并加载全部分组；`--groups` 只筛分组、不删除基础查询。实际 ID 以 `--help` 为准：

| group ID | 追踪位置 |
|---|---|
| `ble-provisioning` | §1 配网/本地协议 |
| `iot-sharing` | §2 家庭/设备分享 |
| `ipc-openapi` | §3 IPC/OpenAPI |
| `dynamic-code` | §4 插件/热更新 |
| `push-background` | §5 Push/后台 |
| `hardware-input` | §6 QR/NFC/USB |
| `cross-runtime` | §7 RN/Hermes/Unity |
| `file-recovery` | §8 文件/恢复 |
| `identity-migration` | §9 迁移/密钥 |
| `payment-receipt` | §10 支付/收据 |
| `privacy-system` | §11 隐私/系统能力 |
| `ios-extensions` | §12；仅 `manual_required` 路由，不分析 IPA |
| `media-voip` | `mobile-voip-media-test.md` |

### 14.3 产物与状态

| 产物 | 内容/用途 |
|---|---|
| `component-inventory.json` | 组件/alias、权限继承与 protectionLevel、读写权限、URI grant、intent-filter、APK 内 DEX/SO/Bundle 条目 |
| `class-list.txt`、`refs/` | 类名与原始查询证据；失败诊断另存 `.log` |
| `advanced-surface.json` | 各功能组信号和引用 ID，路由到审计章节 |
| `audit-result.json` | 总状态、时间、Manifest 哈希、查询 kind/owner/退出码/命中数、诊断与限制 |
| `static-audit.md` | 候选摘要和下一步，不是漏洞报告 |

- 运行状态：`indexed` = 本次请求的索引步骤成功；`partial` = 类清单或部分查询失败；`failed` = 解码/解析等关键步骤失败。退出码依次为 0、1、1；参数错误为 2。失败时可能只有部分文件，先读 `audit-result.json`，不能沿用旧目录证据。
- 功能状态：`candidate` = 有线索；`no_signal` = 本次查询无信号；`pending_analysis` = 未做引用查询且无线索；`tooling_blocked` = 工具/查询不完整且无线索；`manual_required` = 需独立流程。即使是 `candidate`，也要检查 `references_complete`，候选和查询失败可能同时存在。
- 工具始终给出 `vulnerability_verdict=not_assessed`。以上是**索引状态**，不能替代 §13 的覆盖、发现和验证层级；不自动把 `indexed/no_signal` 映射成 `tested/not_applicable`。

### 14.4 接入闭环与能力边界

把候选及从 UI/文档/代码识别到的其它功能合并到任务 `test-progress.json`；登记入口、归属、状态机、证据文件和缺失条件，再按 §13 建 case。针对目标与第三方 SDK 继续读取实现、追调用链、补受控验证、给出修复和同输入回归；测试结果与索引结果分开保存。`no_signal` 不能删除其它来源已发现的功能。

**已自动化**：Manifest 结构索引、APK 条目清单、类型/方法/字符串候选查询、功能分组、失败记录。**未自动化**：完整 Source→Sink 数据流、漏洞判定、目标专用 IPC/Native harness、fuzz/崩溃归因、运行时设备控制、IPA/Mach-O/签名分析。仅列出 `.so` 不等于审过 native；只输入 base APK 不代表覆盖 split、下载插件、资源变体或加固后的真实实现。

离线回归：在任务目录设置 `APP_AUDIT_TEST_ROOT` 指向测试产物目录，再运行 `node --test <repo>\bin\app-static-audit.selftest.mjs`。测试通过证明辅助脚本的已测行为，不证明某个 App 无漏洞或设备→capx 链路已打通。

### 14.5 卡住、超时与流中断的恢复

- CLI 默认把阶段和引用查询进度写到 stderr，最终 JSON 仍只写 stdout；需要机器只读最终摘要时加 `--quiet`。详细工具输出留在输出目录，不把大段日志回传到对话流。
- `audit-progress.json` 在 Manifest、索引、类清单和每个引用查询后更新；`audit-result.json` 是最终结论。对话流断开后先读 checkpoint 和进程状态，再决定从哪一组重跑；不要把旧的非空目录当新输入，也不要把半截结果当完成。
- 子进程有单次超时和 32 MiB 输出上限；Windows 超时会按**当前子进程 PID 的进程树**结束，不使用 `taskkill /IM` 这类名称范围杀进程。工具失败记 `partial/failed`，不伪装成零命中。
- 维护仓库时只枚举明确目录，排除 `node_modules`、`.venv`、浏览器运行目录和历史测试产物；脚本/中间输出放任务目录。PowerShell/ Python 文本统一显式 UTF-8，长命令拆成小步骤。
- `stream disconnected` 是传输层状态，不等于文件回滚；以 `test-progress.json`、checkpoint、哈希和日志为准。用户中断后只处理已知 session/PID，不按进程名批量清理。
