> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 隔离微信与已发布小程序

用于在项目里登录小号、操作已发布小程序，以及通过 AI 读取真实截图后点击、输入和滚动。当前实现是在 Windows Sandbox 内运行完整官方微信；`WeChatAppEx.exe` 是其小程序运行组件，不能作为独立扫码登录容器。默认运行目录自带官方安装包，宿主无需预装微信，但仍需要 Windows Sandbox 组件。

## 连接已有实例

优先复用正在运行的隔离环境。项目入口为 `capx-desktop/build/isolated-wechat/Start-IsolatedWeChat.ps1`，从当前项目/安装根定位，不复制历史工作区盘符。脚本会启动或复用身份匹配的后台，并打开桌面与浏览器；支持 `-NoWindow`、`-NoBrowser`。

宿主默认元数据位于 `%LOCALAPPDATA%\capx-desktop-isolated-wechat\runtime.json`；设置了 `CAPX_DESKTOP_SETTINGS` 时，应从该设置文件所在目录定位当前 runtime。只读取本次选定实例的 `base_url`、`token_file`、`instance_id`、`generation`，不默认套用 wrapper 的 19101 端口。

```powershell
$wxRuntimeFile = Join-Path $env:LOCALAPPDATA 'capx-desktop-isolated-wechat\runtime.json'
$wxRuntime = Get-Content -LiteralPath $wxRuntimeFile -Raw | ConvertFrom-Json
$wxOrigin = ([string]$wxRuntime.base_url).TrimEnd('/')
$wxURI = [Uri]$wxOrigin
if ($wxURI.Scheme -ne 'http' -or $wxURI.Host -ne '127.0.0.1') { throw 'Unexpected isolated API origin' }
$wxToken = (Get-Content -LiteralPath $wxRuntime.token_file -Raw).Trim()
if (!$wxToken) { throw 'Missing isolated-instance token' }
$wxHeaders = @{Authorization='Bearer '+$wxToken}
$wxHealth = Invoke-RestMethod -Uri ($wxOrigin+'/health') -Headers $wxHeaders -TimeoutSec 3
if ($wxHealth.identity.instance_id -ne $wxRuntime.instance_id -or $wxHealth.identity.generation -ne $wxRuntime.generation) { throw 'Runtime identity changed; rediscover the selected instance' }
Invoke-RestMethod -Uri ($wxOrigin+'/api/policy') -Headers $wxHeaders -TimeoutSec 3 | Out-Null
$wxEnvironment = Invoke-RestMethod -Uri ($wxOrigin+'/api/wxdesk/environment') -Headers $wxHeaders -TimeoutSec 3
```

token 只留在请求头变量中，不打印或写入 URL、报告、截图标签和浏览器存储。当前版本的 `POST /api/wxdesk/*` 受 active policy 控制；只有实际操作任务需要且已授权时才调整配置。

宿主 `mode` 为 `sandbox-relay`，沙箱内为 `windows-sandbox`；`available` 只说明控制通道可用。宿主接口通过专用映射目录转发，不会在断线时控制宿主个人微信。宿主与沙箱有各自的 loopback 和 token，不用宿主的 `127.0.0.1` 地址冒充沙箱后台。

## 首次准备

仅在环境未连接且任务需要时生成包和启动；连接已可用时直接选窗口。运行中的沙箱不支持重新生成包。部署更新时，保留现有微信登录环境，优先更新确实需要替换的控制进程；不要为了重试截图随意关闭沙箱。

| 方法与路径 | 请求或含义 |
| --- | --- |
| `GET /api/wxdesk/environment` | `mode`、`available`、`root`、`note` |
| `POST /api/wxdesk/prepare` | 默认 `{"source":"bundled"}`；返回 `configuration`、`sandbox_installed`、`source_mode`、`installer_verified` |
| `POST /api/wxdesk/prepare` | 导入安装包：`{"source":"installer","installer":"实际官方安装包路径"}` |
| `POST /api/wxdesk/prepare` | 兼容客户端文件：`{"source":"client","wechat_exe":"实际 Weixin.exe 或 WeChat.exe 路径"}` |
| `POST /api/wxdesk/start-environment` | 通常传 `{}`；202 只代表已请求启动，随后查询 environment |
| `POST /api/wxdesk/launch` | 连接后传 `{}`，打开已安装的沙箱微信 |

默认安装包位于后台运行目录的 `runtime/wechat/WeChatSetup.exe`，生成时校验复制后的腾讯签名。工具与安装源映射只读；安装包会复制到沙箱内可写目录，校对哈希后从那里启动。按官方交互流程安装，首次登录由用户扫码确认；安装完成或窗口存在都不能替代登录证据。

缺少 Windows Sandbox 时，依据本机组件状态和项目 `scripts/Enable-WeChatSandbox.ps1` 处理，遵循已有授权及系统权限要求。等待用户完成实际需要的重启或扫码，不把时间经过当作完成。关闭沙箱会清除其中的微信安装和账号环境；专用 channel 中的抓包后台状态与 CA 可以保留。长期登录应另选持久环境。

## 窗口与动作参数

`GET /api/wxdesk/windows` 返回 `windows` 数组。每项包含 `id`、`pid`、`title`、`class`、`process`、`kind`、`width`、`height`、`minimized`、`foreground`。`kind` 可能为 `installer`、`wechat`、`miniapp`；`id` 包含窗口句柄、PID 和进程创建时间，是不透明的当前目标标识。不要保存旧 ID 当作固定配置。

该接口还返回 `login_status:"unknown"`。用真实官方微信画面判断登录阶段，不能从枚举到窗口直接报告“已登录”。打开小程序后重新枚举并选择对应 `miniapp`，不要继续对微信主界面发送旧坐标。

| 方法与路径 | 参数与返回 |
| --- | --- |
| `GET /api/wxdesk/screenshot?window_id=URL编码后的ID` | 原始 PNG，按二进制保存并实际查看；不按 JSON 解析 |
| `POST /api/wxdesk/show` | `{"window_id":"当前ID"}` |
| `POST /api/wxdesk/tap` | `{"window_id":"当前ID","x":100,"y":100,"width":原图宽度,"height":原图高度}` |
| `POST /api/wxdesk/input` | `{"window_id":"当前ID","value":"测试文字"}`；先点击输入框，可输入中文；最多 2000 字符，不含换行/NUL |
| `POST /api/wxdesk/key` | `{"window_id":"当前ID","key":"ENTER"}`；支持 `ESC`、`ENTER`、`TAB`、`BACKSPACE`、方向键、`CTRL_A`、`CTRL_F` |
| `POST /api/wxdesk/scroll` | `{"window_id":"当前ID","delta":-360}`；负值向下，正值向上，非零且在 -1200 到 1200 范围 |

截图坐标相对窗口客户区，不是宿主屏幕，也不是项目预览缩放后的像素。`width`、`height` 使用刚查看的 PNG 实际尺寸；前置窗口可能调整位置和超出屏幕的尺寸，应以随后读取的图为准。窗口 ID 或尺寸失效会拒绝点击。`ESC` 是按键操作，不保证每个小程序都将其解释成页面返回；可按新截图点击页面的返回按钮。

```powershell
# $wxWindowID 来自当前 windows 列表；$wxShotPath 是本次测试输出路径。
$wxShotURI = $wxOrigin+'/api/wxdesk/screenshot?window_id='+[Uri]::EscapeDataString($wxWindowID)
Invoke-WebRequest -Uri $wxShotURI -Headers $wxHeaders -UseBasicParsing -TimeoutSec 20 -OutFile $wxShotPath
# 查看图片并取得原图尺寸之后，才构造此次动作。
$wxAction = @{window_id=$wxWindowID;x=$wxX;y=$wxY;width=$wxImageWidth;height=$wxImageHeight} | ConvertTo-Json -Compress
Invoke-RestMethod -Uri ($wxOrigin+'/api/wxdesk/tap') -Headers $wxHeaders -Method Post -ContentType 'application/json; charset=utf-8' -Body ([Text.Encoding]::UTF8.GetBytes($wxAction)) -TimeoutSec 20
```

## AI 测试流程与失败处理

按“新截图 → 一个明确动作 → 等待页面响应 → 新截图核对”执行。同一窗口的动作串行，不能并行抢占前台。响应 `ok:true` 说明操作已发送，结果仍要看画面。加载动画、骨架屏和网络延迟不是页面检查通过的证据。

用户只说“测一下小米”时，可依据当前账号实际可见的小程序名称选择测试对象并说明选择。浏览测试可覆盖首页、分类/列表、商品详情、滚动和返回；依据指定用例扩展，不把泛化测试指令当作下单、付款或修改账号的授权。记录步骤、观察结果、截图和失败原因，不写入真实凭据。

- 超时或连接变化：先重新读 environment/windows 与截图，确认前一个动作是否发生；不要盲目重复点击。
- 遮挡或弹窗：选择实际弹窗窗口，或前置正确目标后重拍；保持尺寸校验，不向宿主微信回退。
- 图片黑屏/无法前置：查看沙箱是否仍有可见桌面、窗口响应和前台条件；不要声称获得了有效截图。
- 仅桌面 iframe 报 token 错误：检查 Wails `App.ApiRequest` 与 `desktop-bridge.js` 的原生认证传输是否为同一新版构建。不要通过关闭鉴权或把 token 写进 iframe URL 修复。
- 维护通道代码时：当前协议为 2，使用固定 `channel/request.json` 和稳定心跳路径；共享目录枚举可能延迟超过短期请求寿命。清理须幂等；鼠标移动、点击/滚轮和恢复位置在同一输入队列中执行，避免恢复位置抢先改变点击目标。

当前界面提供截图和操作入口，AI 决策由接入的客户端执行；没有页面内独立模型推理循环。默认仍按本 skill 直接调用 REST。若任务明确使用 capx MCP，`CAPX_MCP_ISOLATED_WECHAT=1` 将工具范围限制为 `capx_wxdesk_*` 与健康检查；各工具的 body 结构以当前 MCP schema 为准，不与裸 REST 请求体混用。

## 抓包与实测边界

宿主 `/api/wxdesk/*` 的文件通道只转发窗口控制，不会把沙箱的 HTTP 历史自动合并进宿主 `/api/http`。需要小程序接口捕获/CDP 时，先核实并配置沙箱内后台；直接在宿主调用旧 `/api/wxhook/*` 不会自动获得沙箱隔离。

2026-10-01 已使用官方微信 4.1.13 实测“小米Lite”首页、分类、商品详情、滚动与返回首页，以及桌面真实 PNG 传输。证据在项目 `dev/isolated-wechat-xiaomi-test.md` 和 `dev/ui-artifacts/isolated-wechat-xiaomi/`。这是该构建的 UI 实测记录，不证明 HTTP 已解密、其它小程序兼容或未来版本仍通过；后续任务仍需自己的截图与流量证据。
