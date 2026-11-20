> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# Android App 操作与抓包

当前核对的 `/api/mobile/*` 由 `internal/mobile` 的 ADB Android 控制器实现；API 可选，未编入/接线的后台可能返回 501。`ADB_PATH` 可指定本机 adb，其次从 PATH 定位。使用主 skill 中已核对身份的 API origin、token 和当前实例 MITM 代理。

## 设备和平台

`GET /api/mobile/devices` 返回 `{"devices":[{"serial":"设备序列号","state":"device","model":"型号"}]}`。`unauthorized` 或 `offline` 不能作为可操作设备；按实际情况解锁、确认 USB 调试授权或排查连接。

多设备任务对每个请求显式带 `?serial=URL编码后的序列号`，例如 `/api/mobile/screenshot?serial=...`。这不会改变默认设备。`POST /api/mobile/use` 的 `{"serial":"..."}` 会修改共享默认选择，避免并行测试依赖它自动切换。

此版本没有 iOS/WDA 驱动接口。iPhone 通过 USB 被 Windows 识别不代表这些 Android API 可操作它；iOS 任务需先核对实际已有的驱动、服务、版本与状态，再选择对应工作流。不能把这里的 adb 命令、`serial` 或抓包配置写成通用 iOS 实现。接入其它 mobile-mcp/Appium 服务也不等于本项目已集成其能力。

## App 流量路由

先读取 `GET /api/proxy/status`，确认本次实例的 MITM 正在监听。`capture/start` 使用本次监听端口，不能套用另一个槽的端口。操作针对实际手机的代理设置，按任务授权执行。

| 方法与路径 | 参数/含义；除设备列表和默认选择外可带 `?serial=` |
| --- | --- |
| `GET /api/mobile/status` | `serial`、`proxy`、`reverse`、`wired`、`managed`、`proxy_running` |
| `POST /api/mobile/capture/start` | `{"proxy_port":当前MITM端口,"install_ca":false}`；端口 0 取当前监听端口 |
| `POST /api/mobile/ca` | 单独推送当前代理 CA 并打开手机证书设置 |
| `POST /api/mobile/capture/stop` | `{"proxy_port":0}` 停止该设备本控制器保存的会话 |

路由通过 `adb reverse tcp:PORT tcp:PORT` 将手机 loopback 连到宿主，再将设备全局 HTTP 代理设置为 `127.0.0.1:PORT`。API 会拒绝与当前 MITM 监听不符的端口。停止时恢复该会话保存的原代理，只清理它创建且仍匹配的 reverse；不会覆盖其它工具后续改写的设置。

### 手机 Wi-Fi 代理

已安装的新版本另有独立 Wi-Fi 入口，使用当前实例 `GET /api/proxy/lan` 查看 `addresses` 和运行状态；每个地址包含 `host`、`interface`、`subnet`。选择与手机同一网络的电脑网卡，`POST /api/proxy/lan/start` 的 body 为 `host` 与 `port`。在手机 Wi-Fi 手动代理里填返回的电脑局域网 IP 与端口，不能把电脑的 `127.0.0.1` 直接填给未使用 reverse 的手机。`POST /api/proxy/lan/stop` 关闭入口后，手机端需手动关闭代理。该入口不改设备全局代理，也不依赖 ADB。

Wi-Fi 入口与当前实例共享 CA、上游和历史，手机请求经电脑 Capx 的实际路由访问外网；本地代理地址不等于公网出口 IP。电脑需允许这个 TCP 端口的入站连接。此 HTTP 代理方式也可供 iPhone 手动配置，但不代表 `/api/mobile/*` 已具备 iOS UI 操作；iPhone HTTPS 仍需本机安装并开启该 CA 完全信任，目标 App 是否使用代理也要实测。接口不存在时按当前安装版本处理，不预设历史程序具有此能力。

CA 推送到 `/sdcard/Download/capx-ca.crt` 并提示在手机设置里安装。`install_ca:true`、`ca_note` 或 `wired:true` 不证明证书已信任或目标 App 经过代理。按具体 App 的代理/证书行为核验一条属于此次流程的 HTTP 事务；未取得解密请求和响应就报告“路由已配置，解密待验证”。不要把 UI 自动化写成证书固定或私有协议的通用解密方案。

## 手机界面参数

| 方法与路径 | 参数/返回 |
| --- | --- |
| `GET /api/mobile/screenshot` | 屏幕原始 PNG；按二进制保存并查看 |
| `GET /api/mobile/snapshot` | `elements` 与 `source`、`degraded`、`supports_text`、`bounds_accurate`、`note` |
| `GET /api/mobile/foreground` | 当前前台 `package` |
| `POST /api/mobile/launch` | `{"package":"实际 Android 包名"}` |
| `POST /api/mobile/tap` | 坐标：`{"x":100,"y":100}`；或定位：`{"text":"文字"}`、`{"resource_id":"实际ID"}`、`{"content_desc":"描述"}` |
| `POST /api/mobile/input` | `{"value":"ASCII text"}`；先点击输入框 |
| `POST /api/mobile/swipe` | `{"x1":100,"y1":600,"x2":100,"y2":200,"duration_ms":300}`；时长 0 到 10000，0 使用默认 300 |
| `POST /api/mobile/key` | `{"keycode":"KEYCODE_ENTER"}`，或数字字符串 |
| `POST /api/mobile/back` | 返回键；通常传 `{}` |

定位字段同时提供时按 AND 匹配；`partial:true` 对 `text`、`content_desc` 使用子串匹配。不能把其它自动化工具的 `element_id` 或 CSS `selector` 当作该 API 参数。

当前 `mobile/input` 只接受可打印 ASCII，中文需另有实际可用的输入法/自动化后端；隔离微信 `wxdesk/input` 支持 Unicode，不代表手机输入也支持。

元素树优先来自 uiautomator。回退到 dumpsys 时缺文字/描述，且坐标可能不准确；据 `supports_text`、`bounds_accurate` 选定位方式。两者均失败时读取截图后按屏幕原图坐标操作，不因单次失败认定需要卸载模块或修改手机系统。

操作与抓包分别验证：每次界面动作后重拍/重读快照核对目标页面；抓包任务记录对应 HTTP 事务或明确未捕获的原因。只测试 App 页面时无需顺带设置代理、推送证书或修改 active policy。
