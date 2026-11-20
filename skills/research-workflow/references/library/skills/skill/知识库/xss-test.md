> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# XSS：输入、浏览器消费与投递边界

本篇用于授权安全研究中的 XSS 判断。先恢复实际 source→转换/存储→sink→文档/框架→触发动作；字符串出现、HTML 被解析、脚本实际执行和影响另一主体是不同事实。按已证能力报告，不要求读取 Cookie、token 或升级 RCE。

## 类型与真实入口

存储/反射描述数据传递方式，DOM 描述浏览器消费位置，三者可重叠。DOM XSS 也可能消费服务端返回的数据；数据库保存成功或 JSON 返回输入不等于浏览器会执行。

检查实际可控的搜索、详情、错误消息、资料、文件名、通知/评论、富文本、Markdown、分享/回跳、URL/fragment、window.name、postMessage、异步 API 数据及桌面预览。字段名不是判断依据，也不为不存在的功能补投递。记录正常操作、身份、对象、展示页面/组件和触发时间。

## 先恢复上下文

| 实际消费位置 | 需要核什么 |
|---|---|
| HTML 文本 / HTML 片段 | 文本编码、富文本白名单、实际 DOM 结构、再次插入/重解析 |
| 单/双引号或无引号属性 | 引用边界、属性类型、编码及事件属性是否真实形成 |
| JavaScript 字符串 / 模板 / JSON | 语法位置、转义、是否进入可执行脚本；JSON 数据自身不执行 |
| URL / 跳转 / 资源属性 | 实际 scheme/解析、消费者和用户动作；开放跳转、普通资源加载不自动等于脚本执行 |
| DOM sink / 框架封装 | 输入是否到达 innerHTML、document.write、动态代码等实际消费点；仅有关键词不算数据流 |
| 富文本 / Markdown / 模板 | 解析、净化、序列化和后续 DOM 处理的顺序；HTML 被允许可能是正常功能 |
| iframe / sandbox / Worker / 桌面 | 文档 origin、frame sandbox、允许脚本/同源能力、真实执行进程；不能把隔离预览当主站会话执行 |

每次仅改变与当前语法假设有关的部分，保留正常及恢复对照。单引号无反应不排除属性/JS/URL 等另一已知位置；标签被过滤只限定该变体，不需要无依据地遍历所有标签/编码。

## 最小执行证明

使用本 case 的唯一非敏感标记，例如在隔离夹具或适用的已授权页面中执行 `console.log('xss_case_01')`、设置自有标记属性或显示固定文本。alert 可用于局部执行观察，是否被当前 SRC 接收按官方规则核实；不能笼统宣称所有 SRC 禁止 alert(1) 或必须弹真实 Cookie。

保留实际输入请求、原始返回/存储位置、最终 DOM、浏览器/内核版本、页面与 frame URL/origin、触发动作、控制台/事件或可复核结果。不能通过研究者 DevTools、evaluate、控制台粘贴或注入初始化脚本生成执行效果，再说是业务输入触发；自动化可以负责正常投递、点击和观察，验证 payload 必须由实际业务链进入页面。

比较普通文本、适用的语法变体、另一独立标记及恢复；排除原样反射、日志打印输入、旧页面残留、浏览器扩展、调试脚本和模型生成文本。HTML 解析本身只是标记注入线索。无弹窗时核 CSP、事件触发、frame 限制、浏览器抑制与消费者，不写整个功能无 XSS。

## 存储、反射与跨用户投递

- **存储**：自有对象写入→正常展示/预览/通知/审核的实际消费→受影响会话与结果。保存接口成功不证明后续展示已触发。
- **反射**：保存完整请求/URL、实际响应上下文和正常用户可进入的投递方式；不能只展示研究者拼好的本地 HTML。
- **DOM**：分别留 URL/消息/API 数据等来源和真实 sink；hash 不发到 HTTP 服务端，不因抓包没有它排除。
- **跨主体**：自有 A/B 身份便于验证，等价可靠投递/权限证据也可；不强求第二账号，更不向未知用户发邀请或批量拉成员。只在自己的草稿/控制台发生时说明 self-XSS/当前可达范围。
- **异步**：对通知、邮件、导出或管理员预览记录真实消费者；收件箱客户端与主站页面 origin 分开，不能由名称“管理员”推出高权接管。

不窃取 Cookie、localStorage/sessionStorage token 或外带真实凭据。需要网络 canary 时使用当前明确允许的接收端和独立标记，核请求者；图片/链接正常加载可外联，回连本身不证明 JavaScript 已执行。接管、敏感操作与管理员权限另有受控对照，不为 XSS 证明修改插件、写脚本或建立反向连接。

## CSP、HttpOnly、Trusted Types 与净化器

HttpOnly 限制脚本读取该 Cookie，不是“没有 XSS”的证据；能读取自己的 Cookie 也不能证明会话可被盗用。以当前页面、frame 和策略实际限制为准，不擅自关闭 CSP、Trusted Types 或浏览器安全选项做线上证明。

CSP report-only 与 enforce 分开；受限内联事件、eval 和 URL 不代表所有执行位置相同。Trusted Types 针对特定 DOM 注入 sink，不代替输入数据流和权限分析。净化器需核当前版本、配置、允许标签/属性、浏览器重解析和净化后的再次变换；仅匹配一个已知版本不能推出绕过成立。

content-visibility、popover、动画、焦点及指针事件仅在实际 DOM/样式/浏览器和交互条件成立时选择。不要按浏览器品牌永久断言某 API 不支持；缺事件触发不是净化有效的证据。不要靠铺满页面、诱骗真实用户或反复外联增加影响。

postMessage 核 sender origin/source、消息 schema、frame 归属和实际 sink；能收到任意字符串不自动是 XSS。DOM clobbering、原型污染与模板消费各追真实数据流，不从某个属性名直接跳到代码执行。

## 文件、对象存储与响应头

上传 HTML/SVG、改 MIME、签名覆盖 Content-Type 或下载参数只建立候选。用真实浏览器消费自有测试对象，核最终 Content-Type、Content-Disposition、nosniff、重定向、origin、sandbox/CSP 和受影响用户的实际访问方式。

在独立不带业务凭据的存储 origin 中正常执行用户上传 HTML，不自动等于主站 XSS；同一 origin 也需核真实文档/投递。文件上传、对象权限、内容嗅探与脚本执行分别定性，见 [文件上传](file-upload-test.md)。

## 8. XSS → RCE / 自定义协议（短表有指针）

### XSS → RCE

网页 XSS、桌面渲染、preload/IPC/native bridge、后端特权动作和 OS 执行分开关联。管理员本来能编辑插件不代表已从当前 XSS 取得该能力；不为补影响改生产插件、上传 WebShell 或反弹连接。

Electron/CEF 有 process、require、Buffer 或 ipcRenderer 名称不自动证明 Node/系统权限。require.toString() 看起来像 native 不是可信权限判据；没有 remote/require 也不能排除已暴露桥。实际 sender/frame、导航、contextIsolation、sandbox、nodeIntegration、允许的 bridge 方法及执行主体按 [pc-client](../../pc-client/SKILL.md) 核对。

### 自定义协议 → RCE

先从当前实现核注册 scheme、参数解析与处理程序，区分打开应用、加载远端页、访问受限桥及本机执行。不硬套某版 remote gadget 或固定参数名；只能在自有设备/测试构建和既有授权范围内验证最小能力。

协议调起、浏览器弹窗、沙箱内脚本和宿主命令不是同一结论。若 RCE 路径受阻，保留独立已证 XSS/协议问题；缺桥、身份或触发条件保留待核，不把一个失败接口当全客户端无漏洞。执行证据参见 [RCE 分流表](rce-surface-matrix.md)。

## 记录与收口

记录 source、转换/净化、sink、输入引用、页面/frame/origin、浏览器、CSP/Trusted Types、触发、投递身份/对象、实际结果、允许边界、恢复及局限。源码确认、隔离浏览器复现和目标真实复现分别使用实际 validation_level。

删除自有测试评论/文件或恢复字段，并核缓存/异步展示残留；恢复状态和证据不伪称自动完成。缺投递/观测记 pending/blocked，有有效拒绝才限定否定具体假设；不得因请求含 payload 就计 tested。报告遵循 [项目报告规则](../../../rules/vuln-report-format.md)。

## 官方依据

- [OWASP XSS 防护与上下文](https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html)。
- [MDN XSS 与浏览器防护](https://developer.mozilla.org/en-US/docs/Web/Security/Attacks/XSS)。
- [Electron 安全边界](https://www.electronjs.org/docs/latest/tutorial/security)。

