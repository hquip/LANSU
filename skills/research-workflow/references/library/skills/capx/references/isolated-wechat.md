> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 自研 WMPF 小程序宿主与公众号独立壳（2026-11-24 更新）

> **架构变更说明**：旧版 Windows Sandbox 隔离微信方案（`.wsb`、`Start-IsolatedWeChat.ps1`、`/api/wxdesk/prepare`、`/api/wxdesk/start-environment`）已从 `captured.exe` 彻底移除，全面替换为：
> 1. **自研零补丁 WMPF 小程序宿主**（`/api/wxdesk/*` + `/api/wxhost/*` + `/api/ilink/*`，伴生 `bin/capx-wxshim.exe`），无需运行官方 `Weixin.exe` 客户端、无需 Windows Sandbox；
> 2. **公众号独立 Chromium 壳**（`/api/mp/*`），因为 `mp.weixin.qq.com` 是普通 HTTPS 站点，直接以独立 profile + 可选 capx MITM 代理打开即可。

所有请求继续使用当前已核验实例的 `base_url` 与 `Authorization: Bearer <token>`（不打印 token）。写类 / 启动类端点受当前实例 `/api/policy` 的 `allow_active` 策略约束。

## 1. 自研小程序宿主（`/api/wxdesk/*`）

`/api/wxdesk/*` 保留了简洁的窗口/截图/动作契约，但底层改为直接驱动 capx 自研 WMPF 宿主与 CDP 会话：

| 方法与路径 | 参数与作用 |
| --- | --- |
| `GET /api/wxdesk/environment` | 查询自研宿主运行模式、可用状态与 WMPF 运行时信息 |
| `GET /api/wxdesk/windows` | 返回当前已启动宿主实例 `windows`、`available`、`runtime`、`login_status`（`cloud-session`/`pcsdk-qr`）、`devtools_port` |
| `GET /api/wxdesk/keys` | 返回当前 surface 支持的按键名列表 |
| `GET /api/wxdesk/config` | 读取当前 WMPF 加载目录 `root_dir` 及建议预设列表 `presets` |
| `POST /api/wxdesk/config` | 设置 WMPF 加载目录：`{"root_dir":"目录路径"}` |
| `GET /api/wxdesk/local/scan` | 扫描当前加载目录（或 `?root_dir=`）下的本地小程序缓存包 |
| `POST /api/wxdesk/local/files` | 列出指定本地小程序包内文件清单 |
| `POST /api/wxdesk/local/read` | 读取指定本地小程序包内文件内容（只读、限制在目标目录内） |
| `POST /api/wxdesk/launch` | 启动 WMPF 宿主实例（可选 `window_id`、`product_id`、`root_dir`；若同时传 `app_id` 则直接打开小程序） |
| `POST /api/wxdesk/open` | 直接打开指定小程序：`{"app_id":"wx...","window_id":"可选","entry_path":"可选","root_dir":"可选","product_id":0,"use_envelope":false}` |
| `POST /api/wxdesk/stop` | 停止指定实例：`{"window_id":"当前ID"}` |
| `GET /api/wxdesk/screenshot?window_id=...` | 返回当前页面原始 PNG（按二进制保存查看，不按 JSON 解析） |
| `POST /api/wxdesk/{action}` | `action` 支持 `show`、`tap`、`input`、`key`、`scroll`（均需 `window_id`）：<br>• `tap`: `{"window_id":"...","x":100,"y":100,"width":原图宽,"height":原图高}`<br>• `input`: `{"window_id":"...","value":"文字"}`<br>• `key`: `{"window_id":"...","key":"ENTER"}`<br>• `scroll`: `{"window_id":"...","delta":-360}`<br>• `show`: 刷新页面度量/截图状态 |

> **操作节奏**：保持“新截图 → 单步明确动作 → 等待页面稳定 → 新截图核对”的串行流程。`ok:true` 只代表指令已发到 CDP，实际页面变化以新截图为准。

## 2. 底层 WMPF 运行时、Broker 与扫码登录（`/api/wxhost/*`、`/api/ilink/*`）

如需精细排查 WMPF 运行时、伴生 `capx-wxshim.exe` broker、mojo 通道或登录态，可使用底层控制面：

- **环境与运行时**：`GET /api/wxhost/environment`、`GET /api/wxhost/runtimes`、`GET /api/wxhost/markers`、`GET /api/wxhost/shim`、`GET /api/wxhost/shim-probe`、`GET /api/wxhost/shim-run`
- **实例与进程/端口**：`GET /api/wxhost/instances`、`GET /api/wxhost/status`、`GET /api/wxhost/processes`、`GET /api/wxhost/ports`、`POST /api/wxhost/launch`、`POST /api/wxhost/stop`、`POST /api/wxhost/stop-all`、`POST /api/wxhost/reap`
- **Mojo 通道**：`GET /api/wxhost/channel`、`GET /api/wxhost/channels`、`GET /api/wxhost/frames`、`POST /api/wxhost/send`
- **Broker（依赖 `bin/capx-wxshim.exe`）**：`POST /api/wxhost/broker/start`、`GET /api/wxhost/broker/status`、`POST /api/wxhost/broker/launch-applet`、`POST /api/wxhost/broker/login`、`POST /api/wxhost/broker/command`、`POST /api/wxhost/broker/stop`
- **扫码认证（PC SDK QR）**：`GET /api/wxhost/auth/status`、`POST /api/wxhost/auth/qr`、`GET /api/wxhost/auth/qr/image`、`POST /api/wxhost/auth/poll`、`POST /api/wxhost/auth/logout`、`POST /api/wxhost/auth/mint`
- **iLink 配置与诊断**：`GET /api/ilink/status`、`GET /api/ilink/probe`、`GET /api/ilink/wrapper`、`GET/POST /api/ilink/start-config`、`GET/POST /api/ilink/reuse`、`GET /api/ilink/auth-info`

## 3. 公众号独立 Chromium 壳（`/api/mp/*`）

测试微信公众号后台或公众号 H5（`mp.weixin.qq.com`）时不需要 WMPF，直接用 `/api/mp/*` 启动独立 profile 的 Chromium 壳并可自动挂载当前实例 MITM 代理：

| 方法与路径 | 参数与作用 |
| --- | --- |
| `GET /api/mp/shells` | 检测本机可用的 Chromium/Edge 壳可执行文件与默认移动端 UA |
| `GET /api/mp/instances` | 列出所有公众号壳实例 |
| `GET /api/mp/status` | 查询指定实例状态（`?id=mp1`） |
| `POST /api/mp/open` | 启动公众号壳：`{"id":"mp1","url":"https://mp.weixin.qq.com/...","visible":true,"capture":true,"devtools":false,"restart":false}`（`capture:true` 自动挂当前 MITM 代理，也可显式传 `proxy_addr` / `user_data_dir` / `user_agent`） |
| `POST /api/mp/stop` | 停止指定实例：`{"id":"mp1"}` |
| `POST /api/mp/stop-all` | 停止全部公众号壳实例 |

## 4. 边界与排障

- 缺少本机 WMPF 运行时或 `bin/capx-wxshim.exe` 时，`/api/wxdesk/*` 与 `/api/wxhost/broker/*` 会返回明确的 `409/501` 错误，不会静默回退去操作宿主个人微信主号。
- 首次登录扫码仍由用户本人确认；不要把二维码生成或实例启动成功当成已登录。
- 页面加载成功与 HTTP 解密抓包成功分开验证：抓包结论须有当前实例 `/api/http` 中的真实事务 ID 支撑。
