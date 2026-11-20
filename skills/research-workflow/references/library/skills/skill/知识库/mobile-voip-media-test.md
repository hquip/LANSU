> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 移动 VoIP / RTC / 媒体解析与零点击攻击面

> **定位**：本篇覆盖 App 的来电信令、推送唤醒、未接听前处理、音视频编解码器、附件/缩略图自动解析、native 内存安全和联系人信任传播。它不是普通 IM 字段测试，也不是单纯抓包；协议线可配 `im-realtime-test.md`，Native 通用手法配 `frida-hook-guide.md`。
>
> **状态边界**：收到来电、进程被唤醒、能解析一个包、出现崩溃，都只是候选或 DoS 证据。账号接管、任意消息发送、RCE、跨账号传播必须分别证明，不能把“好友关系”或“未接听”直接写成影响。

## §0 典型链条

```text
好友/联系人发起呼叫或推送
→ App 在接听前处理 push / signaling / SDP / RTP / 附件
→ Java/Kotlin/Swift → JNI → native parser/codec
→ 边界检查、长度、状态机或对象生命周期错误
→ 崩溃/状态越权/会话接管/代码执行
→ 若身份和自动发送边界也失效，形成蠕虫传播
```

重点不是“电话响了”，而是**接听前是否已经解析了不可信输入**。呼叫方在好友列表中也不是安全边界：好友身份只能降低业务层的发起门槛，不能替媒体解析器或 native sink 做安全校验。

## §1 识别组件和依赖

### 1.1 Java/Kotlin/ObjC 入口

静态搜：

```text
VoIP / RTC / SIP / SDP / ICE / STUN / TURN / RTP / RTCP
CallManager / IncomingCall / CallService / Telecom / ConnectionService
FirebaseMessagingService / MiPush / PushReceiver / fullScreenIntent
onMessage / onNewToken / onReceive / notification / PendingIntent
MediaCodec / AudioTrack / AudioRecord / Surface / WebRTC / PeerConnection
protobuf / ByteBuffer / Parcel / Base64 / gzip / attachment / thumbnail
```

重点追踪：`push → 唤醒 Service/Receiver → 呼叫状态机 → 信令解码 → 媒体初始化`。每一步记录调用进程、是否需要会话、是否发生在接听前。

### 1.2 Native / 第三方库入口

```text
libwebrtc / libjingle / pjsip / linphone / libopus / libvpx
libavcodec / libavformat / FFmpeg / MediaCodec JNI
AAC / AMR / G722 / Opus / H264 / H265(HEVC) / AV1 / WebM / MP4
```

对 APK 做三张表：

| 表 | 记录 |
|---|---|
| 解析器 | 协议/容器/codec、库名、版本、入口 JNI |
| 不可信输入 | push、信令、SDP、RTP/RTCP、附件、缩略图、远端 URL |
| 敏感 sink | `memcpy/memmove`、长度转换、数组/ByteBuffer、native 解码、文件/URL 加载、会话/Token 写入 |

## §2 核心源码审计

### 2.1 来电/推送预处理

| Source | 校验点 | Sink | 候选问题 |
|---|---|---|---|
| Push payload / deep link | sender、签名、nonce、过期时间、会话绑定 | `onReceive`/`onMessage` 后启动 Service/Activity | 未授权唤醒、伪造来电、Notification/Full-screen Intent 越权 |
| SDP/JSON/Protobuf 信令 | 长度、类型、状态机、呼叫双方绑定 | PeerConnection/codec 初始化 | 未接听前触发解析或状态越权 |
| RTP/RTCP/二进制帧 | 包长、序号、分片、codec 参数 | native decoder | OOB/UAF/整数溢出/资源耗尽 |
| 图片/音频/视频附件 | MIME、大小、压缩层数、解码库版本 | thumbnail/preview/autoplay | 自动解析器内存破坏或路径越权 |
| 联系人/好友关系 | 服务端确认关系，不信客户端布尔 | 自动回拨、转发、邀请、通知 | 账号被控制后自动扩大攻击面 |

### 2.2 必读的函数模式

```text
onMessage/onReceive/onBind/onTransact
→ parse/decode/deserialize
→ JNI/native bridge
→ MediaCodec/PeerConnection/FFmpeg/Opus
→ token/session/notification/startActivity
```

特别检查：

- 长度字段是否先转成 `int/short` 再分配或复制；
- `ByteBuffer` 的 limit/position 是否由远端字段控制；
- native 回调对象是否可能在异步线程释放后继续使用；
- codec 参数、帧数、分辨率、采样率是否有上限；
- 同一呼叫是否可以重复 `offer/answer/hangup` 触发状态机；
- 解码、通知、文件写入是否发生在认证前；
- `PendingIntent` 是否 immutable、Intent 是否显式、调用方是否校验。

## §3 零点击/未接听前验证

### 3.1 安全实验夹具

只准备自己的 A/B/C 三个账号或模拟器：

```text
A → B：一次来电，B 不接听
B → C：仅在 A/B 结果确认且全部为自有账号时做一次链路验证
```

不使用真实联系人、不批量拨号、不自动发送给通讯录。离线媒体样本优先，在线呼叫只触发一次并保存时间线。

### 3.2 观察点

```text
来电前进程状态
→ push 到达
→ Service/Receiver 唤醒
→ 是否创建会话/写入 Token
→ 是否启动解码器/MediaCodec
→ 是否弹通知/全屏 Activity
→ 不接听时是否已产生异常、崩溃或权限变化
```

证据包括：脱敏 logcat、进程崩溃栈、capx/Hook 时间线、账号 A/B 会话状态。**无声通话、响铃或启动进程本身不是漏洞**。

### 3.3 内存安全验证

优先在本地 harness 或测试构建中使用 ASan/HWASan、GWP-ASan、调试符号和 bounded fuzz；生产包只做最小、单样本、可回收验证。记录：

```text
输入来源 → 解析函数/so → 崩溃信号 → 栈/模块/版本 → 是否可重复
```

崩溃先定性为 DoS/内存安全候选；不要在真实设备上继续开发利用链。RCE 结论必须有独立、受控、无持久化的本地实验依据。

## §4 蠕虫传播与好友信任

检查四个独立边界：

1. **来电身份**：from/to 是否由签发票绑定，不能只信客户端字段；
2. **关系校验**：好友/群关系由服务端确认，不能用本地联系人或 `isFriend` 布尔决定高权限；
3. **自动传播**：账号被控制后是否能无交互拨号、发消息、转发附件或邀请下一人；
4. **平台差异**：Android/iOS 的 push、CallKit/Telecom、WebRTC/native codec 路径是否不同。

只有 A→B、B→C 均在自有测试账号上成立，且明确记录“无需接听/无需点击”的触发条件，才可以描述为传播链候选。不能把“攻击者在好友列表”当作风险已消失的理由。

## §5 交叉路由

| 发现 | 继续阅读 |
|---|---|
| VoIP/RTC/客服信令字段 | `im-realtime-test.md`、`websocket-test.md` |
| Push/通知/Intent/PendingIntent | `mobile-app-test.md` §3.3 |
| native parser/codec/JNI | `mobile-app-test.md` §3.2、`frida-hook-guide.md` |
| Protobuf/二进制帧/反序列化 | `websocket-test.md`、`deserialization-test.md` |
| 自动下载/预览/缩略图 | `file-upload-test.md`、`xxe-test.md` |
| 账号/好友关系/自动发送 | `idor-test.md`、`logic-test.md`、`authbypass-test.md` |

## §6 修复核对

- 来电信令和媒体包在认证、完整性、长度和状态校验后才进入 parser；
- 解析器与主账号/权限进程隔离，启用沙箱和内存安全编译；
- 更新 WebRTC、codec、FFmpeg、protobuf 等依赖并保留版本清单；
- 不用好友关系代替消息签名和服务端身份绑定；
- 全屏通知、PendingIntent、自动播放和附件预览遵循最小权限与用户交互；
- 账号异常时吊销会话、限制自动发起和联系人扩散。
