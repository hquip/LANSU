> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# macOS 与 Linux：身份、授权和文件边界

用于已授权 PC 客户端及其本地 helper 的审计。先建立正常调用，再用自有普通用户、第二个测试用户、未获授权的测试应用做对照；系统级组件在隔离副本中验证。下面是调查与证据方法，不提供利用载荷。

检索词：`XPC`、`audit token`、`bookmark`、`Sparkle`、`TCC`、`D-Bus`、`polkit`、`systemd`、`Flatpak`、`portal`。
记录 OS 构建号、CPU 架构、应用与 helper 版本、发布签名、安装范围、调用者 UID、会话、已有授权。开发构建与发布构建分开归因。
每个结论需要：`可控输入 → 实际接收进程 → 身份/动作/对象校验 → 被使用的文件或能力 → 对照结果`。

## 1. macOS XPC / Mach：调用者是谁，允许做什么

从 App 内的 XPCServices、MachServices 声明、LaunchAgent/LaunchDaemon 配置、客户端 connection 创建代码反查服务。先分清每用户服务与系统服务，不能按名字推断执行权限。

| 入口或线索 | 技术检查与技巧 | 正常 / 低权对照 | 证据与误报排除 |
|---|---|---|---|
| 接受新连接 | 追到 listener 接受分支、签名 requirement 设置位置、连接启用时机 | 正常发布客户端 / 自有无对应签名测试客户端 | 服务端拒绝路径与实际调用方身份；仅能建立连接不等于敏感方法可用 |
| 以 PID 查询身份 | 检查身份是否来自当前消息/连接的可信凭据，是否缓存 PID 后另查磁盘路径 | 正常调用 / 应用正常重启、重新连接后调用 | 时间线与当前发送者绑定；PID、进程名或路径字符串单独不能证明代码身份 |
| audit token | 静态追踪 token 来源与传递路径；来自内核消息元数据的身份不可等同请求体内自报 UID/PID | 正常身份 / 请求字段与真实发送者身份不一致的无害请求 | 记录采用哪一份身份；不要把私有 `NSXPCConnection.auditToken` 当通用公开 API |
| 签名 requirement | 检查 Team、签名标识、所需 entitlement 的具体范围，区分字符串比较与系统签名验证 | 正常应用 / 同团队但不在允许产品范围的自有测试应用 | 放行范围是否符合产品信任模型；同团队放行可能是有意设计 |
| 逐方法授权 | 为导入、诊断、更新、代理配置、读取文件分别定位授权点 | 正常角色读自己对象 / 普通角色访问第二个测试用户对象 | 需要方法、目标对象、返回值和服务端实际访问一致；签名通过不能代替对象授权 |
| 回调与 endpoint 传递 | 检查导出的 callback、转交的 XPC endpoint 是否重新绑定调用者和任务 | 原会话回调 / 注销后旧回调或第二个测试会话引用 | 任务所属用户、连接生命周期、返回目的地；仅保存 endpoint 不等于可越权使用 |
| 安全解码 | 核对接口允许的类、容器内部类型、可选字段、解析失败行为 | 正常 DTO / 缺字段、错误类型、小规模边界样本 | 参数被拒位置与进程退出原因；异常或崩溃单独记录，不认定 RCE |
| 异步队列 | 检查认证结果是否脱离连接长期缓存，任务恢复后是否保留原始对象所有者 | 正常提交完成 / 自有账号退出、切换后查看任务 | 入队与执行时身份、最终输出归属；UI 消失不能证明任务越权 |

公开 API 选择按目标 SDK 核对：C XPC 有 `xpc_connection_set_peer_code_signing_requirement`；`NSXPCConnection` 有 `setCodeSigningRequirement(_:)`。旧系统上的 fallback 必须另审，不能把较新 API 的保证套给旧代码。[Apple 签名验证说明](https://developer.apple.com/forums/thread/681053)、[NSXPCConnection API](https://developer.apple.com/documentation/foundation/nsxpcconnection/setcodesigningrequirement%28_%3A%29)。
需要把代码身份绑定到收到的 XPC 消息时，审查是否正确使用 `SecCodeCreateWithXPCMessage` 及后续有效性/requirement 校验；创建代码对象本身不是授权通过。[Apple Security API](https://developer.apple.com/documentation/security/seccodecreatewithxpcmessage%28_%3A_%3A_%3A%29)。

## 2. macOS 文件能力：bookmark、entitlement、TCC

| 入口或线索 | 技术检查与技巧 | 正常 / 低权对照 | 证据与误报排除 |
|---|---|---|---|
| 用户选择文件 | 同时记录选择器授予的文件范围、读写模式和实际文件标识 | 用户明确选择的测试文件 / 从未选择的相邻测试文件 | 获授权文件可读是预期能力，不是 sandbox 绕过 |
| Security-scoped bookmark | 跟踪 bookmark 创建来源、存储所属账号、resolve 的 stale 状态和 scope 生命周期 | 同一测试用户恢复书签 / 第二测试用户或切换账号后恢复 | 记录解析 URL 与实际打开对象；过期书签处理错误与越权分别记录 |
| 目录 bookmark | 检查授权目录是否被误当成任意路径授权，后续导入是否扩大访问范围 | 目录内无害文档 / 范围外自有测试文档 | 需要证明访问超过已授范围；目录授权覆盖子项通常符合用户选择 |
| App Group / shared container | 检查共享的是哪些应用、哪些数据、哪个业务租户 | 合法同组应用 / 不具对应 entitlement 的自有测试应用 | 把 App Group 系统边界与应用内账号边界分开；同组共享本身不是漏洞 |
| helper 接收路径 / FD | 追到真正打开文件的进程，核对打开前后对象身份、作用域与调用者授权 | helper 处理已选测试文件 / 普通用户请求越出已授范围的自有测试文件 | 路径白名单检查和最终文件对象都要有证据；不能只展示字符串接受 |
| 隐私能力 | 分别检查文件夹访问、Full Disk Access、辅助功能、Apple Events 等状态 | 已获授权的操作 / 干净测试账号中拒绝授权的相同操作 | 记录实际 responsible process、MDM/用户既有授权；不能只因没有弹窗就认定绕过 |
| entitlement 与运行态 | 比较主程序、扩展、helper 的签名声明和实际受限行为 | 发布包正常路径 / 官方支持的功能关闭状态 | entitlement 存在说明声明能力，不证明运行态权限一定获得 |
| Keychain 使用 | 从调用代码核对项目所属账号、访问组或 ACL、注销后的引用与使用目的 | 正常账号使用测试凭据 / 第二个自有账号访问同一测试项目 | 用测试凭据和访问结果作证；发现 Keychain API 字符串不构成泄露 |

`startAccessingSecurityScopedResource()` 成功后应与 `stopAccessingSecurityScopedResource()` 配对；失配可造成资源泄漏，不能直接升级为越权结论。[Apple scope 生命周期](https://developer.apple.com/documentation/foundation/url/startaccessingsecurityscopedresource%28%29)。
App Sandbox、POSIX/ACL、系统保护与隐私许可是不同限制；出现 `EACCES` 或 `EPERM` 时结合调用位置和日志定位，错误码本身不唯一。[Apple 文件访问说明](https://developer.apple.com/documentation/security/accessing-files-from-the-macos-app-sandbox)、[Keychain ACL](https://developer.apple.com/documentation/security/access-control-lists)。
TCC 验证优先使用干净测试账号与已有快照，保留设置截图及授权时间；不要为了复现直接修改 TCC 数据库。MDM 已预授权限的行为应按其策略归因。[Apple 隐私策略与归属调查](https://support.apple.com/guide/deployment/dep38df53c2a/web)。

## 3. macOS 安装、更新、后台 helper

| 面 | 技术检查与技巧 | 正常 / 低权对照 | 证据与误报排除 |
|---|---|---|---|
| Sparkle appcast | 记录内嵌 Sparkle 版本、feed、更新通道、版本比较和签名配置 | 正常官方更新元数据 / 测试通道内缺失或不匹配元数据 | 需要进入哪一步、在哪里拒绝；feed 是 HTTP 或未签名不能单独证明安装可控 |
| 下载、解包、替换 | 分别定位归档签名校验、解包目录与最终 App 签名校验 | 正常测试更新包 / 本地副本完整性不匹配包 | 仅观察拒绝行为；归档校验和 App code signing 是不同证据 |
| 差分与完整包 | 比较二者是否走相同产品、版本、签名和目标路径约束 | 同版本合法完整包 / 对应合法差分包 | 不能把任意错误的差分输入当可达面；记录签名前置条件 |
| 更新缓存 / 恢复 | 查看缓存、备份、pending 状态文件的拥有者、父目录权限和最终使用者 | 正常恢复 / 自有普通用户读取或操作测试副本的权限结果 | 可写缓存只有被高权消费者信任使用才形成越界候选 |
| LaunchAgent / Daemon | 审查配置中的程序、参数、工作目录、环境来源、Mach 服务和文件权限 | 正常用户范围 helper / 第二测试用户调用系统范围 helper | 记录实际运行 UID；名为 Daemon 或存在于 plist 中不证明已启动为 root |
| helper 注册与更新 | 跟踪 `SMAppService` 状态、主 App 与 helper 版本匹配、禁用后的客户端行为 | 已启用 / 用户按产品支持方式禁用后的查询 | 登录项通知或系统批准只说明后台注册；敏感业务方法仍需要自身授权 |
| 卸载与迁移 | 在快照副本观察残留 socket、状态文件、旧版本 helper 与账号绑定 | 正常卸载再装 / 第二测试用户使用残留接口 | 残留文件不等于残留能力；需服务在运行、可达且返回越权结果 |

Sparkle 的签名与 feed 能力按嵌入版本判断；例如文档说明签名 feed 从 2.9 起验证，不能因旧版缺少该可选配置直接报漏洞。[Sparkle 官方更新与签名文档](https://sparkle-project.org/documentation/)。
`SMAppService` 从 macOS 13 起用于管理 App 内 helper；旧版 `SMJobBless` 路径要独立审查身份要求与安装逻辑。[Apple Service Management](https://developer.apple.com/documentation/servicemanagement/smappservice)。

macOS 只读起手命令：以下为 macOS 的 zsh/bash 示例，`PC_APP` 必须替换为已授权应用副本的绝对路径；对 helper 单独重复，不在本 Windows 工作区执行。

```sh
PC_APP='/absolute/path/to/AuthorizedApp.app'
codesign -dr - "$PC_APP"
codesign --display --entitlements - --xml "$PC_APP"
```

这些命令只显示签名要求与 entitlement，不证明签名当前有效、helper 正在运行或任何敏感能力已获授权。语法依据：[Apple designated requirement 调查](https://support.apple.com/guide/deployment/dep38df53c2a/web)、[Apple entitlement 导出](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)。

## 4. Linux D-Bus、Unix socket 与传递 FD

| 入口或线索 | 技术检查与技巧 | 正常 / 低权对照 | 证据与误报排除 |
|---|---|---|---|
| system / session bus | 记录 bus 类型、名称、对象路径、interface、member 与服务 UID | 正常已登录用户 / 第二测试用户的同名对象 | 同名不代表同一 bus 或实例；方法可内省不等于可执行 |
| 消息发送者 | 追踪服务是否使用 bus 给出的 unique sender 及可信 credentials，而非参数内自报 UID | 正常调用 / 请求声明用户与真实测试调用者不同 | 记录 unique name、可信 UID 和最终授权主体；可连总线不等于业务许可 |
| 名称所有权变化 | 核对异步回复、代理和缓存是否绑定当前名称所有者 | 正常应答 / 自有服务正常重连后的应答 | 用 owner 变化时间线解释结果；不能按可复用 well-known name 长期缓存权限 |
| PID / ProcessFD | 检查 credentials 缓存生命周期；运行环境支持时考虑 `ProcessFD` 语义 | 正常调用 / 自有进程退出重启后的任务状态 | `ProcessFD` 与裸 PID 区分，缺少可选字段本身不构成漏洞 |
| 传递 UNIX_FD | 追踪接收 FD 的实际类型、访问模式、对象归属、关闭时机与委托范围 | 正常测试文件 FD / 另一自有测试对象或不符预期类型 | FD 是已打开对象的能力；参数中的整数不是另一进程可直接复用的 FD |
| 路径与 FD 混用 | 检查校验对象与最后使用对象是否一致，是否把 FD 再转路径重新打开 | 正常同对象 / 测试副本移动、正常改名后再次处理 | 记录两阶段对象身份；路径变化只是信号，需证明服务处理了未授权对象 |
| Properties / signals | 分开检查 `Get`、`GetAll`、变更方法与主动信号中的对象过滤 | 正常自己的任务 / 第二测试用户的任务订阅 | 方法已拒绝但信号泄露也要独立记录；公共状态广播可能符合接口契约 |
| 私有 Unix socket | 读取 socket 及父目录权限、抽象/文件系统地址、peer credentials 校验 | 同一用户 / 第二测试用户的只读状态请求 | 可连接、目录权限宽或本地监听只作为候选；最后看身份和动作授权 |

D-Bus 规范定义 `GetConnectionCredentials`、可选 `ProcessFD` 与 `UNIX_FD` 传输含义；审查目标库如何暴露这些信息，不能把传输认证替代应用方法授权。[D-Bus 规范](https://dbus.freedesktop.org/doc/dbus-specification.html)。

## 5. polkit：动作、对象与授权缓存

- 建立 `interface.member → action_id → subject → details → 最终受保护操作` 对照表，查到实际服务端调用，不能只扫描 `.policy` 文件。
- 审查 action 是否过粗：读取诊断、改变系统设置、管理更新等操作应与各自业务边界一致；共用 action 不自动是漏洞，要看保护强度和对象差异。
- 服务端应基于真实调用者构造 subject；关注 `system-bus-name` 绑定及 `unix-process` 所需身份信息，不能只相信客户端提供的 PID。[polkit subject 定义](https://polkit.pages.freedesktop.org/polkit/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html)。
- `details` 中的对象、路径、租户应来自已验证业务上下文；用同一自有账号的允许对象和另一测试对象对照，保留服务端传给 polkit 的值。
- 对 active/inactive/local、普通用户/管理员分别记录预期策略；会话属性只是授权输入的一部分，不要把“本地用户”直接等同可信管理员。
- 检查 `is_authorized`、`is_challenge`、取消和授权服务异常的分支；无认证代理导致失败是环境结果，不能写成方法不需要授权。[polkit 授权结果](https://polkit.pages.freedesktop.org/polkit/eggdbus-interface-org.freedesktop.PolicyKit1.Authority.html)。
- `AUTH_SELF_KEEP` / `AUTH_ADMIN_KEEP` 可能使同 action 与 subject 的后续检查暂时通过，即使 details 不同；在自有测试会话中比较缓存前后、对象变化前后，区分预期缓存与错误的权限扩大。[polkit 规则与缓存](https://polkit.pages.freedesktop.org/polkit/polkit.8.html)。
- 仅在用户明确触发的正常动作中观察交互授权，不用批量请求制造认证弹窗。保留 action、subject、授权结果、最终操作与时间线。[polkit 交互授权 API](https://polkit.pages.freedesktop.org/polkit/PolkitAuthority.html)。

## 6. systemd、配置与临时文件消费者

| 面 | 技术检查与技巧 | 正常 / 低权对照 | 证据与误报排除 |
|---|---|---|---|
| unit 与 drop-in | 对照磁盘配置、有效属性、实际进程；检查 unit、环境文件、工作目录及所有父目录权限 | 正常管理员配置 / 普通测试用户的可写范围 | 文件可写需连到被高权进程采用；磁盘变更未加载不能当运行态证据 |
| system / user unit | 分开记录管理器范围、User/Group、启动程序和 socket activation | 自己的 user unit / 系统服务接口 | 用户能管理自己的 unit 通常是设计权限，不是本地提权 |
| 配置包含与环境 | 追到 include、插件路径、代理、日志路径和二次读取的输入源 | 正常只读配置 / 自有测试副本的边界路径 | 变量存在不证明被执行；看消费者和解释语义 |
| RuntimeDirectory / StateDirectory | 核对目录生命周期、拥有者、mode、多个服务共享关系 | 正常服务私有数据 / 第二用户只读访问测试数据 | 缺少这些选项只算配置线索，等价的手工安全目录可能已实现保护 |
| 临时文件 / 日志轮换 | 检查创建、重开、恢复、清理使用的对象是否一致，观察可预测命名与父目录 | 正常单实例 / 两个自有实例顺序运行、正常中断恢复 | 仅用测试副本和小样本；文件竞态猜测需要对象与时间线支持 |
| 沙箱设置 | 审查 `PrivateTmp`、`ProtectSystem`、`ReadWritePaths`、`NoNewPrivileges` 的实际适用范围 | 官方默认配置 / 官方支持的受限运行方式 | 某项未启用不等于越权；还要看 DAC、MAC、namespace 与应用授权 |

systemd 选项存在版本差异，依据已安装版本核对语义，尤其区分配置中声明与运行时有效限制。[systemd.exec 官方手册源](https://github.com/systemd/systemd/blob/main/man/systemd.exec.xml)。

## 7. Flatpak、门户与桌面集成

- 同时记录应用 metadata、用户及系统 override、运行实例、portal 动态授权；只看 manifest 会漏掉实际权限来源。[Flatpak sandbox 权限](https://docs.flatpak.org/en/latest/sandbox-permissions.html)。
- 文件选择器中“可看见宿主文件”与 App “获准读取某文件”分开验证。用户选定文件后返回的授权访问属于 portal 设计；用未选相邻测试文件做对照。[FileChooser portal](https://flatpak.github.io/xdg-desktop-portal/docs/doc-org.freedesktop.portal.FileChooser.html)。
- 文件导出、保存、打开 URI、打印、屏幕共享分别建立来源应用、父窗口、请求 handle、response 与授予范围；不要把一项许可推论成所有门户都开放。
- 检查第二测试用户、第二测试应用、取消选择、关闭窗口及恢复会话时，响应与文件能力是否仍绑定正确请求；仅复用显示名称不能证明应用身份相同。
- 审查 `--filesystem`、`--talk-name`、设备与 X11/Wayland 相关权限是否为产品所需；宽权限是隔离弱化线索，报告还需具体可达输入和越界影响。
- 对 `.desktop`、URI handler、文件关联与宿主 helper 的集成，记录经过桌面代理前后的参数语义、对象和执行身份；仅能启动已注册应用不认定代码执行漏洞。

Linux 只读调查示例：在授权 Linux 环境的 bash 中逐段使用；示例标识必须替换，`PC_BUS_NAME` 必须是已确认正在运行的目标服务。内省发送只读协议请求，`--auto-start=no` 避免按需启动；若内省不可用，转向静态接口定义，不调用未知业务方法。

```sh
PC_UNIT='authorized-client.service'
systemctl cat "$PC_UNIT"
systemctl show "$PC_UNIT" -p User -p Group -p ExecStart -p FragmentPath -p DropInPaths -p PrivateTmp -p ProtectSystem -p NoNewPrivileges
PC_BUS_NAME='org.example.AuthorizedClient'
PC_OBJECT_PATH='/org/example/AuthorizedClient'
busctl --system --auto-start=no introspect "$PC_BUS_NAME" "$PC_OBJECT_PATH"
PC_FLATPAK_ID='org.example.AuthorizedClient'
flatpak info --show-permissions "$PC_FLATPAK_ID"
```

用户级目标改用对应的 `systemctl --user`、`busctl --user`，保持同一测试用户上下文；不把系统与用户结果混合。命令依据：[systemctl 官方手册源](https://github.com/systemd/systemd/blob/main/man/systemctl.xml)、[busctl 官方手册源](https://github.com/systemd/systemd/blob/main/man/busctl.xml)、[Flatpak CLI](https://docs.flatpak.org/en/latest/flatpak-command-reference.html)。
完成后为每个候选写明：正常对照是否成功、低权对照在哪层受阻、尚缺的输入控制或权限条件。配置问题、跨用户访问、隐私越权、提权和代码执行分别定级，不跨越尚未证明的边界。
