> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# IM / 实时通信 攻击手册（SSE / 客服 / 私信 / 群 —— 协议语义层）

WebSocket 的**协议层**（握手 / Origin / CSWSH / 走私 / Socket.IO / 二进制）在 `websocket-test.md`。本篇管**实时通信的业务语义**：读懂 `from`/`to`/`type`/`sid`/`pin` 各字段是干嘛的 → **发件人身份伪造 · 消息类型滥用 · 会话遍历 · 跨域同后端**。SSE（`text/event-stream`）在 websocket 篇完全没有，本篇补齐。

**认到在线客服 / IM 私信群 / 工单会话 / 机器人对话 / SSE 推流就领这篇——这类洞不出在参数级，出在「协议字段可控」。**

## 0. 红线（IM 特有，先看）

- **身份伪造只对自己自证**：用自己的号伪造成「自己的另一个号 / 自己」，或伪造成官方客服后**只发给自己**，截图证明字段被信任即停。**禁**冒充官方对**真实用户**发消息、钓鱼、行骗。
- **读他人会话只读一条证明存在**，禁批量导出私信/客服记录。
- 消息类型滥用（伪造订单卡片等）**发给自己的会话**自证渲染，不投给真实用户。
- 拉群/加好友/改群这类写操作按 `rules` 越权红线：能加自己/测试号一次即停，不骚扰真人。
- 与 `rules` 冲突以 rules 为准；版式认 `vuln-report-format.md`。

## 1. 识别实时/IM 端点

**四种传输**：
- **WebSocket** `wss://`：协议层测试走 `websocket-test.md`；本篇只测其承载的 IM 语义。
- **SSE（Server-Sent Events）**：`Accept/Content-Type: text/event-stream`、前端 `new EventSource(url)`、URL 常见 `chatSseStream`/`/sse`/`/stream`/`/events`，服务器单向推 `data:` 帧。
- **长轮询 long-polling**：反复 `GET /poll?cursor=` 挂起返回。
- **HTTP RPC**：客服/IM 就是一组普通 HTTP 接口（`sendMsg`/`getChatSessionLog`/`getHistory`/`createSession`）。

**从 JS / 抓包找**：`EventSource(`、`new WebSocket`、`/im/`、`/chat`、`/waiter`、`/kefu`、`/customer`、`sendMessage`、`getChatSession`、`from`/`fromPin`/`sessionId`/`sid`。
**场景**：在线客服、IM 私信/群聊、工单对话、AI 机器人客服、站内信/通知推送。

## 2. SSE 专项（websocket-test 没有的）

SSE 是**单向服务器推流**。关键弱点：**`EventSource` 原生 API 不能自定义请求头**（不能带 `Authorization`），开发者为了让 SSE 能用，鉴权常被放宽——要么靠 cookie（可 CSRF），要么把身份塞进 **URL 参数**（可篡改），要么干脆不校验。

| 认 | 打 | 出什么算成 | 假点 |
|---|---|---|---|
| SSE 端点 `text/event-stream`，`EventSource` 连接 | **去掉 cookie/token 直连**（`curl -N 'https://t/chatSseStream?...'`），看是否仍推流 | 无任何凭证就推出会话/数据流 | 缺凭证即 401/断流 |
| 身份在 URL 参数（`?userId=`/`?from=`/`?pin=`） | 改成别人 id/pin | 推出**别人**的消息流 | 参数被服务端票覆盖 |
| 断线重连 `Last-Event-ID` 头/参 | 注入/越界 id | 拉到历史/他人事件 | 仅本会话游标 |

`curl -N`（不缓冲）是测 SSE 的顺手工具：`curl -N -H 'Accept: text/event-stream' 'https://target/chatSseStream?from=VICTIM'`。

## 3. IM 协议语义攻击（命根）

### 3.1 发件人身份伪造（`from` 可控）

**认**：发消息/建会话请求体里带 `from`/`fromPin`/`senderId`/`app`/`fromApp` 字段，且**该字段跟着请求走**、不是从登录票里取。
**打（只对自己自证）**：
```
# 冒充任意用户发起会话/发消息：
POST /chat/sendMsg  {"from":{"pin":"OTHER_USER"}, "to":{...}, "type":"text", "content":"x"}
# 冒充官方客服身份（app 段指向客服应用 + 客服 pin）：
{"from":{"app":"jd.waiter","pin":"jimi_vender_1"}, "to":{"pin":"自己的号"}, ...}
```
**算成**：对端/回包显示消息发件人是你**填的那个身份**（别人 / 官方客服），而你并未持有该身份的票。用「发给自己的号」截图证明字段被信任。
**假点**：`from` 被服务端用会话票里的真实身份覆盖；填别人就 403；只是昵称展示不影响会话归属。
**红线**：证明「字段可控 = 服务端信任前端身份」即停，**不冒充官方对真实用户发消息**。

### 3.2 消息类型滥用（`type=text` → `card`/`rich`/`template`）

**认**：消息体 `type`/`msgType`/`contentType` 决定客户端**怎么渲染**；普通用户界面只能发纯文本 `text`，但接口不校验 type 白名单。
**打**：把 `type` 改成 `card`/`richText`/`template`/`order`/`goods`/`link`，配 `metaInfo`/`data`/`extra` 塞伪造内容：
```
{"from":{...}, "type":"card",
 "metaInfo":{"title":"您的订单已发货","orderId":"伪造","jumpUrl":"https://钓鱼","img":"..."}}
```
**算成**：会话里渲染出你注入的**伪造订单卡片 / 富媒体 / 带跳转的钓鱼卡片**（普通用户本无权发的类型）。发给自己的会话自证渲染。
**假点**：type 有服务端白名单，非法 type 被降级成 text 或拒收；卡片内容被服务端模板固定、前端字段不生效。

### 3.3 会话遍历（`sid`/`pin`/`groupId`/`conversationId` 枚举）—— IM 版 IDOR

**认**：读历史/会话记录接口带会话标识（`getChatSessionLog`/`getHistory`/`getMsgList`），标识可枚举。
**打**：换 `sid`/`pin`/`conversationId`/`groupId` 为别人/邻近值；无鉴权口直接遍历。
**算成**：读出**他人**私信/客服对话/群消息正文（不是自己的、不是公开广播）。**只读一条证明存在**。
**假点**：标识是不可枚举的长随机；服务端按票校验归属；只出自己会话。
> 与 `idor-test.md` 同源，IM 场景标识多、鉴权常漏，单列。

### 3.4 收件人越权（`to` 可控 / 拉群）

**认**：`to`/`toPin`/`groupId` 决定收件人/操作对象。
**打**：给任意用户/群发消息；把自己/测试号拉进任意群；改群公告/踢人（写操作按红线：能操作自己/测试号一次即停）。
**算成**：向非好友/未加入的群成功发消息或入群 = 关系链校验缺失。
**假点**：`to` 要求已建立会话/好友关系；操作被群权限拦。

## 4. 跨域名同后端（`.com` 注册 → `.de` 接口读）

**认**：同一集团多个国家/品牌站（`brand.com` / `brand.de` / `brand.co.jp`）**共用同一 IM/客服后端**——favicon、响应头、接口路径结构、错误码一致。
**打**：在**校验最松的那个域**（常是小语种站 / 老站）注册号或拿票 → 拿这套凭证去**另一个域**的 IM 接口读写。或直接对不同域打同一 `getChatSessionLog`，看会不会返回同一后端的跨域数据。
**算成**：先核实产品是否要求按品牌/区域/租户隔离，并建立自有 A/B 身份与对象对照；一个域的票在另一个域读取本不应取得的私有会话或执行本不应允许的操作，才算越界。共享后端、正常跨域登录或读取自己的消息不算漏洞。
**假点**：各域独立后端（数据不通）；网关按 Host 强隔离；票带域绑定。
> 资产关联手法见 `recon-methodology.md`；这是「同后端 → 借最弱域打进强域」的横向，不是 CORS（SRC 不挖 CORS）。

## 5. 发签票口（userSig / IM token 签发）—— 与登录认证口交叉

腾讯 IM / 声网 / 融云等 RTC/IM 用 `userSig`/`token` 签发口换会话票。若签发口 `identifier`/`userId` 跟请求走、票里不绑 userId → **签发别人身份的 IM 票**。
详见 `剧本/登录认证口.md` 第 5 步、`剧本/消息评论口.md` 第 4 步：`identifier` 换别人；v2 403 改 v3；回包 `nonce` 以 `MIIE`/`-----BEGIN` 开头当私钥 load。

## 6. 实战流程

```
1. 识别传输(WS/SSE/长轮询/RPC) + 抓一轮正常收发，记全字段
2. SSE：去凭证直连 + URL 身份参改别人
3. 拆消息字段语义：谁是 from/to/type/sid → 逐个试可控性
4. from 伪造(对自己自证) → type 滥用(发自己会话) → sid/pin 会话遍历(读一条)
5. 有多品牌/多国域：最弱域拿票 → 打其它域同后端
6. 有 userSig/token 签发口 → 转 登录认证口 第5步
7. 命中即按 vuln-report-format 成稿；越权红线全程守住
```

## 7. 落地引哪篇

| 命中 | 引 |
|---|---|
| WS 握手/Origin/CSWSH/走私/二进制 | `websocket-test.md` |
| 会话遍历（读他人）| `idor-test.md` |
| 消息里存储 XSS / 富文本 | `xss-test.md` + `剧本/消息评论口.md` |
| URL 预览/卡片抓取 SSRF | `ssrf-test.md`（一发即停）|
| userSig/token 签发换身份 | `剧本/登录认证口.md` 第5步 |
| 多域同后端资产关联 | `recon-methodology.md` |

## 8. 领这篇的口

`剧本/消息评论口.md`（评论/私信/群/IM/通知）——本篇是它的 IM 协议语义加深；`剧本/登录认证口.md`（发签票口）。**认到客服/IM/SSE 就领这篇按 §3 四类逐个试字段可控性，别只当「聊天框」发个 XSS 就走。**
