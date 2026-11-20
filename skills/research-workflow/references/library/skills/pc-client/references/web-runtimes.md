> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 桌面 Web 运行时、扩展与本地服务审计

用于 Electron、CEF、WebView2、Tauri 和浏览器扩展配套客户端。先读主技能的范围和证据等级；本页只描述授权测试副本中的审计方法，不自动执行目标或发送网络探测。
API 名称按 2026-09-26 查阅的一手文档核对；实际判断必须绑定目标的框架版本、发行构建、平台和配置，不能把当前默认值套给旧客户端。
每项输出 `外部入口 → 实际文档/frame → bridge/channel → 宿主校验 → 受保护能力 → 生命周期 → 正常/拒绝证据`。
canary 是研究者创建的固定标记、测试记录或临时文件；页面 JS 算术只证明该 JS 上下文运行，不能证明原生代码执行或 RCE。

## 1. 从用户动作建立可达路径

先建立窗口表：主窗口、登录、帮助、消息详情、附件预览、错误页、支付说明、插件配置、打印预览各一行，记录窗口 ID、初始 URL、最终 URL、preload/bridge、profile/partition 和账号。
分别走启动、深链唤起、导入、查看远程内容、注销、换账号、重开窗口；窗口创建后才动态挂上的 bridge 必须补记。
在解包副本中检索 `BrowserWindow|webPreferences|preload|ipcMain|contextBridge|CefMessageRouter|CoreWebView2|invoke_handler|connectNative`，保留调用点和调用方，不能用命中数量代替可达性。
把每个候选归到远程网页、远程业务数据、本地导入文件、普通本地进程、应用管理员五种输入条件；前提不同的结果不能合并评级。
正常对照使用产品预期的入口；拒绝对照只改变一项身份、来源、文档、窗口或范围，避免同时变很多参数而无法解释结果。
静态结论需给出输入来源与校验函数；动态结论需同时给出入口实际可达、宿主记录和受保护效果，单纯 UI 提示不足。

## 2. Electron：preload 暴露能力与 IPC 发送者

定位 `contextBridge.exposeInMainWorld`、`ipcMain.handle/on` 及 preload 的返回值，逐条画出暴露函数到文件、网络、打开外部链接、插件或进程 API 的调用链。
记录页面能否选择 channel、方法名、路径、URL、任务 ID，以及 main 是否独立验证这些字段；包装了函数不意味着参数被约束。
检查回调包装是否把 Electron 事件对象或过宽的对象引用传给网页；现代版本限制直接跨 bridge 传递 `ipcRenderer`，不能据此断言自定义包装安全。[contextBridge API](https://www.electronjs.org/docs/latest/api/context-bridge)
对相同的只读 canary 请求，比较受信顶层页面、同窗口子 frame、另一业务窗口的结果；记录 main 看到的真实 `senderFrame`，不要相信消息体自报的 origin。
同源页面也可能承载用户投稿或插件内容；来源校验解决文档来源问题，业务权限仍须绑定账户、对象和具体动作。
出现不该可达的 bridge 时先报告能力暴露；只有继续确认其授权缺失及受保护影响，才能上升为越权或执行漏洞。[Electron 安全指南](https://www.electronjs.org/docs/latest/tutorial/security)

## 3. Electron：导航、子 frame 与弹窗

定位 `loadURL/loadFile`、`will-navigate`、`will-frame-navigate`、`setWindowOpenHandler`、重定向处理和窗口复用逻辑，列出所有能换文档的路径。
不要只跟主 frame：`will-navigate`/`did-navigate` 观察主 frame，子 frame 需对应的 frame 事件；同文档导航也应单独记录。[webContents API](https://www.electronjs.org/docs/latest/api/web-contents)
用自有受信页面和不受信测试页面对照顶层导航、嵌套 frame、弹窗、重定向后落点；记录 URL 解析后的 scheme、host、port，避免只记录地址字符串前缀。
检查最终文档继承了哪些 preload 能力、权限回调和账号；进入帮助页或错误页不应自动继承主业务窗口的全部权限。
在测试副本中让只读异步请求跨一次正常导航完成，观察返回值交给原请求文档还是新文档；日志应关联文档/请求标识，而非仅有窗口 ID。
DevTools 人工执行脚本只能辅助观察；如果外部输入无法让该脚本或能力调用发生，不能把它写成远程入口。

## 4. Electron：session、partition 与权限生命周期

定位 `session.fromPartition`、`partition`、`persist:`、Cookie 操作、清理存储、`setPermissionRequestHandler` 和 `setPermissionCheckHandler`，建立窗口到 session 的映射。
同名 partition 会复用 session；权限检查与权限请求是不同环节，子 frame 请求要核对实际请求来源。[session API](https://www.electronjs.org/docs/latest/api/session)
正常对照为账号 A 的主窗口访问 A 的测试对象；拒绝对照为登出后、账号 B、预览窗口或新开窗口读取同一 canary。
观察窗口关闭是否只是销毁 UI，账号缓存、服务工作线程、授权状态和宿主侧对象映射是否还存在；重开窗口再测，避免只验证瞬时状态。
对摄像头、屏幕、剪贴板等权限，只比较授权决策和自建数据；不同业务来源不能仅凭共用一个 session 得到相同授权。
共享 Cookie 可能是产品明确设计，需证明违反账户或窗口信任边界；清理缓存不等于注销，注销也不必清空所有非敏感缓存。

## 5. Electron：自定义协议与本地资源映射

定位 `protocol.handle`、旧版 `register*Protocol`、`registerSchemesAsPrivileged`，记录每个 scheme 注册在哪个 session、映射哪个目录或后端。
使用自有目录内的正常资源和目录外的另一个无敏感 canary 对照，核对 URL 解析、解码、路径归一化、目录约束与实际打开文件之间的关系。
检查资源 MIME、HTML/脚本处理及代理转发头；“能读到字节”和“内容在受信来源执行”是两条不同的证据链。
对不同 partition 分别确认协议 handler 是否存在以及行为是否一致；不要因默认 session 安全就推断所有窗口安全。[protocol API](https://www.electronjs.org/docs/latest/api/protocol)
若文件在打包资源内本来就应公开，读到它不是任意文件读取；本地管理员修改包后获得代码执行也不是远程信任边界突破。

## 6. CEF：JS Router 到浏览器进程

定位 `CefMessageRouterBrowserSide`、`OnQuery`、`OnProcessMessageReceived`、`CefV8Handler` 和 JS 查询函数注册；查询名称可自定义，不能只搜 `cefQuery`。
对每个 handler 记录收到的 browser、frame、request 和 persistent 状态，追到业务分派；只检查 browser 主页面会遗漏实际发起请求的子 frame。
正常与拒绝对照使用相同查询内容，分别来自允许页面与不允许的测试页面/子 frame；在宿主断点或日志上确认处理分支是否命中。
查看多 handler 链：某 handler 返回未处理后是否进入后续通用 handler；“前一个模块拒绝”与“整个请求拒绝”必须区分。
查询成功回包只证明查询被接受；若回包是固定字符串或 renderer 自己生成的值，不能推断任意原生能力。
相关回调参数与 handler 分派语义见 [CEF 官方 message router 头文件](https://github.com/chromiumembedded/cef/blob/master/include/wrapper/cef_message_router.h)。

## 7. CEF：持久查询和文档销毁

核对 router 与 `OnBeforeBrowse`、`OnBeforeClose`、`OnRenderProcessTerminated`、context 创建/释放事件的接线，特别检查封装层是否漏传回调。
审计 `OnQueryCanceled` 后的队列、计时器和工作线程：旧请求的 callback、身份和临时文件引用是否还被业务层使用。
以自有只读异步任务对照正常完成、导航、关闭窗口、注销后的结果；不要通过强制崩溃或高频洪泛制造事件。
记录取消是否只发生在 router，宿主后台任务是否也失去提交权限；若新账号收到旧账号 canary，保留原请求和新会话映射证据。
框架提供取消语义不代表产品已正确接线；出现迟到回包也不自动构成越权，要确认接收者和数据边界。[CEF 取消与生命周期接口](https://github.com/chromiumembedded/cef/blob/master/include/wrapper/cef_message_router.h)

## 8. WebView2：host object 和 WebMessage

定位 `AddHostObjectToScript`、`WebMessageReceived`、`ExecuteScript`、`PostWebMessageAsJson/String` 及其参数转换；标注所有通用“方法名→反射调用”或“路径→宿主操作”代理。
核对消息来源、参数 schema、具体动作权限和宿主对象成员；只校验初始化 URL 或只检查消息自带的 origin 都不能覆盖后续文档。
正常对照用允许页面调用一个只读成员；拒绝对照为导航后的不允许页面、未登录状态和自建子 frame，记录真正触达宿主的 API 与对象。
检查 `AreHostObjectsAllowed`、`IsWebMessageEnabled` 是否随页面信任级别更新，是否只设置一次后复用整个控件。
确认原始对象是否仅用于受信页面，返回类型是否意外继续暴露可调用对象；JSON 数据返回和任意对象访问的能力范围不同。
来源校验、专用消息与功能限制原则见 [WebView2 安全指南](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security)。

## 9. WebView2：脚本注入与导航时序

定位 `AddScriptToExecuteOnDocumentCreated` 的每个注册点；记录注入内容、可触达文档、移除时机及其是否引用账号数据。
覆盖 `NavigationStarting`、`FrameNavigationStarting`、`ContentLoading`、重定向、新窗口，观察文档变化后旧 host object 是否被撤销。
正常导航与拒绝导航使用自有页面；把消息产生时的文档与宿主处理时的文档分别记下，避免把异步期间的新 `Source` 误当成原发送者。
在重定向后重复一次只读 bridge 检查，在控件复用后再重复一次；初始地址通过校验不代表最终页面通过校验。
官方说明 document-created 脚本会作用于后续导航，并建议在新文档加载时移除暴露对象；实际移除效果须按产品测试。[WebView2 导航安全](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/security)

## 10. WebView2：用户数据目录与多 profile

从环境创建、用户数据目录和 profile 选择处建立映射，区分同一 UDF 下的不同 profile、进程复用和应用自身的账号缓存。[用户数据目录文档](https://learn.microsoft.com/en-us/microsoft-edge/webview2/concepts/user-data-folder)
用账号 A/B 的自有 canary 比较 Cookie、IndexedDB、缓存业务响应和宿主内存对象；磁盘隔离与宿主隔离分别记录。
测试关闭最后窗口、完整退出应用、再次启动、清理 profile 后的差异，明确数据实际寿命。
能在本用户 profile 中看到本用户 Cookie 通常只是存储事实；需给出不应具有访问权的另一主体、读取途径和影响。
若只能在调试构建观察到现象，保留构建差异，不能直接声称发行版受影响。

## 11. Tauri：capability 叠加与自定义 command

先区分 Tauri 主版本，定位 `src-tauri/capabilities`、配置中的启用项、窗口/webview label、remote URL 范围和按平台启用条件。
同一窗口命中多个 capability 时要计算合并后的权限；一个文件写得很窄不代表实际权限很窄。[Tauri capabilities](https://v2.tauri.app/security/capabilities/)
单独检查 `#[tauri::command]`、`invoke_handler`、构建时 `AppManifest::commands` 与 command 内鉴权；不要把插件权限限制自动套给所有自定义 command。
正常对照为预期窗口调用自有测试对象；拒绝对照为无该业务权能的窗口、remote 页面或另一账号，记录最终 command 是否进入。
Tauri 官方说明默认注册的应用 command 与显式配置的权限模型存在需要关注的区别，报告应展示目标实际构建配置和拒绝结果。[自定义 command 权限](https://v2.tauri.app/security/capabilities/)

## 12. Tauri：scope、事件与后台任务

定位文件、HTTP、shell、opener、插件 command 的 scope 以及自定义校验；检查实现是否真正消费 scope，不能把 JSON 中出现限制视为执行证据。
比较 scope 内外的自有 canary，记录路径归一化、资源选择、批准范围以及实际操作对象；权限允许 command 和限制 command 参数是不同层面。[Tauri permissions](https://v2.tauri.app/security/permissions/)
审计事件广播、后台任务结果和跨窗口消息的接收列表；只读测试观察是否把某窗口的账号数据发送给所有窗口。
用正常取消、关闭窗口和换账号覆盖后台任务生命周期，确认结果提交仍绑定原请求者与账户。
预期提供本机脚本功能的 command 不自动是漏洞；需要证明低信任内容获得了产品未授予它的能力。

## 13. 浏览器扩展：网页到扩展的第一跳

读取 `manifest.json` 的 content script 匹配范围、`all_frames`、`externally_connectable`、可访问资源和权限，再追 `postMessage`、`onMessage`、`onMessageExternal` 的分派。
把网页 DOM、content script、service worker、扩展页面四种主体分开；同一 tab 内的不同文档/frame 不能只用 tab ID 代表身份。
正常对照为产品允许的网站或扩展 UI；拒绝对照为研究者控制的不允许页面和子 frame，宿主日志记录平台提供的 sender 信息。
检查 `sender.origin/url` 与字段 schema，再追消息是否换成高权限下载、跨域读取或 native host 操作；网页自报 URL 不能承担鉴权。
content script 的隔离世界不隔离共享 DOM 数据；扩展收到内容脚本消息仍需按低信任输入处理。[Chrome 扩展消息安全](https://developer.chrome.com/docs/extensions/develop/concepts/messaging)
仅能让扩展收到消息，或仅发现宽 host 权限，仍是候选；需证明消息越过实际授权边界。

## 14. Native Messaging：扩展到本地宿主

定位 `connectNative/sendNativeMessage`、host manifest 的 `path`、`allowed_origins`、注册位置及 native host 分派器，画出两跳来源验证。
`allowed_origins` 约束浏览器允许调用宿主的扩展，不能代替扩展对网页来源的检查；普通网页需经扩展中转才能走这条链。[Native Messaging 官方文档](https://developer.chrome.com/docs/extensions/develop/concepts/native-messaging)
对自有无害消息记录网页来源、扩展 ID、消息类型、宿主操作；分别在扩展层与宿主层观察拒绝，确定校验缺失在哪一跳。
对照长连接中的注销、重新连接和账号切换，确认会话能力不被旧 port 或旧任务保留；不从“本地进程已启动”推断执行漏洞。
检查二进制/manifest 所在目录权限及安装范围，但同一用户本来可修改自己的扩展配置时，必须说明额外跨过了什么边界。
service worker 可被停止并再次唤醒；身份不能只存在未持久化的临时全局状态中，需检查恢复后是否默认放行。[扩展 service worker 生命周期](https://developer.chrome.com/docs/extensions/develop/concepts/service-workers/lifecycle)

## 15. localhost HTTP 与 WebSocket

小程序开发工具或模拟器的预览内容经原生网络能力访问本机服务时，另读[预览宿主边界](preview-host-boundaries.md)，将普通预览来源与调试上下文权限联系起来。研究者强开调试、框架自己的CDP或其它任务窗口不能替代目标正常运行的证据。

从客户端配置、监听表和正常功能日志确定服务归属、绑定地址、路由和调用方式；不得把同端口的其他程序误算成目标服务。
对每个只读接口分开记录网络可达、浏览器是否允许发起、响应能否被读取、服务是否鉴权四层结果；CORS 主要控制跨源响应共享，不等于服务认证。[Fetch 标准](https://fetch.spec.whatwg.org/)
正常对照使用产品已取得的测试会话；拒绝对照为无凭证、过期凭证、另一个自有会话，观察真实服务端响应而不只看前端按钮。
WebSocket 单独核对握手 Origin、认证以及后续消息权限；非浏览器客户端可以构造 Origin，故它不能独立代表本地调用者身份。[RFC 6455 第 10 节](https://www.rfc-editor.org/rfc/rfc6455.html#section-10)
对重启、端口变化和登录态变化检查旧 token/连接是否失效；只在目标测试实例操作，不扫描其他用户会话或批量探测本机服务。
浏览器版本、代理和本地网络策略会影响请求到达；被浏览器阻断与服务端正确拒绝是不同结论，保留每层证据。

## 16. Loopback OAuth：回调与会话绑定

定位授权请求生成、外部浏览器启动、loopback listener、回调解析、code 兑换、PKCE verifier 存储和会话提交，画出单次登录事务。
核对只监听 loopback、实际绑定地址、临时端口和关闭时机；loopback 回调使用 HTTP 本身并不构成明文传输漏洞。[RFC 8252](https://www.rfc-editor.org/rfc/rfc8252.html)
在身份提供方测试环境用自有账户比较正常流程与不匹配事务、错误 verifier、已取消流程和重复回调；只记录接受/拒绝，不保留可复用授权码。
两个同时发起的测试登录必须各自绑定发起窗口、账户选择、issuer、redirect URI 和 verifier；不能用全局“最后一次请求”覆盖前一个事务。
检查 CSRF 与授权码注入防护的实际机制；使用 state 或符合条件的 PKCE 等机制时，要证明事务绑定，不能仅凭缺少某个参数下结论。[OAuth 安全最佳实践](https://www.rfc-editor.org/rfc/rfc9700.html)
本地回调返回成功 HTML 只代表收到请求；须确认最终会话绑定正确，不能把 UI 成功页等同于登录完成。

## 17. 报告时保留的最小证据

- 范围：产品版本、构建类型、OS、运行时版本、原始文件摘要、测试账号与窗口/文档标识。
- 路径：外部输入在哪里进入、在何处归一化、哪个宿主 handler 接收、哪项校验缺失或实际阻断。
- 对照：同一 canary 的正常允许记录和应拒绝记录，每轮只改变一个边界条件，并说明结果是否跨重启稳定。
- 影响：把 JS 执行、bridge 可达、越权读写、原生执行分别描述；没有原生执行证据就不写 RCE。
- 限制：仅静态确认、仅调试构建、必须本机高权限、必须主动打开文件等前提必须保留。
- 复核：修复后重放相同正常/拒绝对照，确认正常功能仍可用且拒绝在宿主边界生效。
