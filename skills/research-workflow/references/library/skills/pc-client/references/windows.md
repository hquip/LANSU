> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# Windows：把入口追成可验证的权限边界

适用：EXE/MSI/MSIX、.NET/Qt/原生桌面程序、伴随服务、更新器与驱动。Web 运行时另读 [web-runtimes.md](web-runtimes.md)。调查与复现分开：管理员调试权限不能冒充普通调用者权限。

## 1. 从一次操作找到真实处理进程

选择打开附件、导入、更新、修复、同步或诊断包生成中的一个动作，记录时间、输入样本 SHA-256、版本和当前身份。

ProcMon 按产品进程树收集文件、注册表、进程/线程事件，保存原始 PML 后再过滤。看 Process Create、Load Image、CreateFile、RegQueryValue 的时间和调用栈。只过滤主 EXE 会漏掉 updater、COM server、打印/预览 helper。[Process Monitor](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)

观察技巧：

- 正常文件与只改一个字段的文件对照，用样本标记关联日志，不凭时间接近认定因果。
- 冷启动、第二次打开、缓存命中、更新后启动分别观察；解析与缓存读取常是不同路径。
- 记录进程创建时间，避免 PID 重用；记录 worker 身份，不沿用 GUI 的身份假设。
- GUI 无变化时看异步输出、临时文件与回调；前台没反应不等于没处理。

只读起手命令：示例路径、PID、服务名须换成已确认目标，不是自动发现结果。

```powershell
$clientExe = 'C:\Lab\Client\Client.exe'
$clientDir = Split-Path -Parent $clientExe
$clientPid = 1234
$serviceName = 'ClientService'
Get-FileHash -LiteralPath $clientExe -Algorithm SHA256
Get-AuthenticodeSignature -LiteralPath $clientExe |
  Select-Object Status, StatusMessage, SignerCertificate, TimeStamperCertificate
Get-CimInstance Win32_Process -Filter "ProcessId=$clientPid" |
  Select-Object ProcessId, ParentProcessId, ExecutablePath, CreationDate
Get-NetTCPConnection -OwningProcess $clientPid -ErrorAction SilentlyContinue |
  Select-Object LocalAddress, LocalPort, RemoteAddress, RemotePort, State
Get-Acl -LiteralPath $clientDir | Format-List Owner, AccessToString
sc.exe qc $serviceName
sc.exe sdshow $serviceName
```

`Get-Acl` 展示 DACL，不直接计算特定令牌的有效权限。命令行/环境变量可能带票据，按需采集并脱敏。签名状态应结合验证环境解释；离线吊销查询失败不直接等于篡改。[Authenticode 查询](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/get-authenticodesignature)

## 2. 具体入口与定位技巧

| 面 | 找什么代码/产物 | 对照或归因技巧 |
|---|---|---|
| MSI 修复/回滚 | CustomAction、InstallExecuteSequence、CustomActionData | 安装/修复/卸载/失败回滚各自追输入与运行身份 |
| MSIX/桌面桥 | AppxManifest、扩展、full-trust companion | 包身份与外部 helper 分开；声明能力不等于调用成功 |
| 自更新恢复 | staging、manifest、差分基包、备份包 | 下载失败、验签失败、旧基包各自检查拒绝路径 |
| 单实例转发 | mutex、pipe、第二次启动参数 | 新唤起是否错误复用首个高权窗口/会话权限 |
| 继承句柄 | CreateProcess、STARTUPINFOEX、句柄传递 | 测试子进程报告 canary 句柄类型/权限，不读真实内容 |
| 共享内存/事件 | CreateFileMapping、全局/会话对象 | 消息能写入与消费者采信分别证明；检查读写 ACL |
| COM 本地服务 | CLSID、AppID、LocalServer32、接口方法 | 激活权限与敏感方法权限分别检查；看模拟身份失败分支 |
| Shell 预览/缩略图 | preview handler、thumbnail provider | 列目录/选中文件是否触发，不能只测双击 |
| 拖放/剪贴板 | IDataObject、OLE、虚拟文件、延迟渲染 | 实际读取时格式/长度/路径是否与初始校验一致 |
| 搜索/索引/同步 | IFilter、属性处理器、占位文件、水合 | 本地文件、远端下载、后台索引三种来源分开 |
| 打印/扫描/转换 | 文档 parser、spool/export helper | 追外部文件到 helper；存在打印服务不等于提权 |
| 会话隔离 | RDP、快速用户切换、锁屏 worker | 同机不同用户/会话的对象与批准是否混用 |
| 凭据代理 | Credential Provider、SSO broker、证书选择 | 谁可请求签名/票据，结果与谁绑定 |
| 驱动设备接口 | INF、设备 ACL、DeviceIoControl、IOCTL | 普通用户可打开与可调用哪些动作分别验证 |

## 3. DLL/插件加载：三个条件缺一不可

搜索受包身份、KnownDLLs、SxS、已加载模块及 LoadLibraryEx flags 影响；顶层库用绝对路径，也不能推断依赖库来源。[官方搜索规则](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)

1. 用 Load Image 与文件事件确认最终模块路径，不只收集 NAME NOT FOUND。
2. 确认低权限主体能写被搜索目录/文件，记录有效权限和前提。
3. 证明正常业务动作到达加载点；需管理员手动启动、特定插件或旧配置时写清。
4. 在测试副本中以行为固定的标记组件验证一次加载并恢复，保留模块路径、签名策略和进程身份。

误报排除：缺 DLL 但没加载；可写目录不在搜索链；修改前已拥有同等级任意代码执行；加载策略实际拒绝。用户插件目录加载用户插件可能是设计功能。

## 4. Named Pipe/COM：连接成功不等于提权

管道由安全描述符与调用令牌约束；通用写权限可能包含创建实例权限，应检查实际访问位。[Named Pipe 安全](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights)

建立 `endpoint → owner → client token → action → checked identity → resource → server token` 表。

- 正常客户端先请求版本/自己的对象，确认帧长度、序号、响应方式。
- 普通调用者再请求同一动作，第二个自有 OS 账户作隔离对照。进程名、PID、消息里的 userId 都不能代替已验证的调用者身份。
- 每个敏感动作检查资源授权；连接阶段认证不等于可指定任意文件/项目/账户。
- 追模拟调用者、执行动作、恢复身份、错误返回的顺序，检查失败是否错误回退为服务权限。
- 单实例转发、重连、取消、过期请求各自测试，查是否沿用旧身份。

管理员启动的调用器只能作诊断基线；能连管道、能调健康接口、能激活 COM 对象都不能独立证明提权。

## 5. 路径边界：检查实际打开了谁

在专用临时根下建 `allowed/` 与 `outside-fixture/` 两份不同内容的测试文件；后者代表应用授权目录之外，但仍是自有夹具。

分别记录解析→规范化→权限检查→实际打开→清理：

- 相对路径基于工作目录、安装目录还是文档目录？二次启动是否变化？
- 大小写、尾点/空格、分隔符、Unicode、别名和链接在检查/使用阶段是否一致？
- 解压每个条目是否留在目标目录；逐项大小与汇总大小分别检查。
- 只读链接、自有 canary 覆盖、失败回滚分别取证；TOCTOU 用测试构建同步点定点重现，不靠无限循环。

用句柄对应的最终文件/文件身份佐证，而非只比路径前缀；命名空间语义不能凭外观推断。[Windows 路径语义](https://learn.microsoft.com/en-us/windows/win32/fileio/naming-a-file)

## 6. 安装、更新与修复的状态图

`发现版本 → 下载 → 验签/产品绑定 → 解包 → helper → 替换 → 首启迁移 → 清理/回滚`

MSI custom action 可调用 EXE、DLL 或脚本；读动作来源、执行序列与传入属性，不能只看安装目录。[Custom Actions](https://learn.microsoft.com/en-us/windows/win32/msi/custom-actions)

- 拒绝路径分开：哈希错误、签名无效、签名有效但产品错误、旧版本/错误架构、差分基包不匹配。
- manifest 和包同属低信任来源时，哈希一致仅说明自洽，不代表发布者可信。
- channel、URL、本地路径由谁配置？低权 UI 传给 helper 后是否再次授权？
- 下载中断、校验后中断、替换后首启失败分开回放，检查备份包/日志/权限和下一轮重试。
- 改一个字节后被拒绝，只证明该拒绝路径，不能代替产品绑定、降级和路径检查。

## 7. 驱动与设备接口

仅在确实随客户端分发驱动时进入此分支，记录版本、签名、设备接口和调用者。

静态追 `CreateFile(device) → DeviceIoControl → dispatch → access/length/lifetime checks → resource`：

- 设备 ACL 和每个 IOCTL 访问位分别检查；分派需比较完整控制码。
- 输入/输出长度、结构版本、计数乘法、输出初始化、取消及对象生命周期分别建例。
- 核心指针/缓冲区问题用本地测试构建或可恢复 VM 的 instrumentation/harness 归因，不在办公宿主替换驱动。
- 结论分可达性、根因、可复现崩溃；缺充分证据不声称内核执行/提权。

参考：[IOCTL 安全处理](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/security-issues-for-i-o-control-codes)。
