> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 组合面、二阶链与验证技巧

用于同步/网盘/协作、远控、编辑器、设备管理、解析器、插件与更新链。假设来自真实功能/代码；面族名称只作检索提示。

按具体漏洞影响判断成立条件时，读取 [non-rce-findings.md](non-rce-findings.md)；本篇继续负责组合路径、生命周期对照和证据卡，不重复维护判据。

## 1. 谁制造输入，谁处理输入

先区分陌生网站、远端协作者、普通本地进程、另一 OS 用户、插件、租户成员、管理员。不同攻击者前提不能混用。

| 易漏的来源 | 下游触发点 | 技术技巧 | 误报边界 |
|---|---|---|---|
| 共享文档/协作消息 | 自动预览、索引、转码 | 自有 A/B 只改标题、正文、附件之一，关联消费者 | 显示内容不等于本地执行 |
| 同步冲突 | conflict resolver、旧对象恢复 | 离线编辑、在线撤销后重连，核对归属与版本 | 合法合并冲突不等于越权 |
| 同步删除/恢复 | tombstone、回收站、restore | 自有对象删除恢复，对比撤权前后 | UI 缓存和后端访问分开 |
| 云占位/虚拟文件 | 水合、缓存、索引器 | 列目录/选中/打开/导出分别观察真实读取者 | 未下载不代表 parser 已测 |
| IDE/项目文件 | 任务、调试配置、工具链 | 未信任/可信工作区对照，记录提示前后 | 用户同意执行任务属于功能 |
| Git/构建元数据 | diff/merge、过滤器、子模块 | 导入、预览、构建分别追踪 | 主动运行脚本与自动处理分开 |
| 插件/主题/语法包 | 加载器、解释器、native binding | 来源、批准能力、加载路径、升级后权限对照 | 可编程插件自身执行不自动是 RCE |
| AI 桌面助手/MCP | 工具调用、本地 broker | 外部内容是否影响批准、路径作用域或身份，保存工具日志 | 口头声称执行/算术输出不能单独证执行 |
| 游戏 replay/资源包 | 解压、反序列化、脚本 VM | 只读预览与加入/回放分开，保留最小样本 | 文件损坏崩溃不等于 RCE |
| HTML/邮件/分享卡片 | rich preview、URL resolver | 显示、渲染、外部导航、宿主桥逐层观察 | XSS、请求发送、宿主执行分别定性 |
| 通知/锁屏动作 | 后台 service、点击回调 | 未登录/锁屏/解锁/换账户后重放自有事件 | 平台允许的显示不等于绕认证 |
| 外设描述/发现广播 | 配对、自动下载配置 | 自有硬件/模拟器标记 ID，对比配对前后/撤销后 | 被发现与可控制分开 |
| 诊断压缩包 | 解包器、日志 viewer | 自有 canary 跟踪采集→导出→预览 | 日志含标记不必然泄密 |
| 自动恢复 | checkpoint、session restore | 取消后重启，看旧授权/句柄是否错误恢复 | 正常会话恢复可能符合设计 |
| 管理策略 | GPO/MDM/远程配置→agent | 用户级/管理员级/远程策略优先级与缓存 | 管理员下发命令不等于低权漏洞 |

## 2. 写出可证伪的假设

不要只记“测 IPC”，写成：

> 普通本地调用者可提交导出请求，服务端可能未验证对象归属。正常请求只导出 A 的测试对象；变体指定 B 的自有测试对象，以结果标记和处理身份判断。

一次固定调用者、对象、动作、版本与时间，只改变一个维度；再按发现组合条件。正常请求也要成功，否则变体失败没有排除意义。

重点组合：

- **写入→消费**：谁在何时读配置/模板/包？是否还有验签、用户确认、重新授权？
- **路径→对象**：映射后真实对象是否仍属于调用者，不能只比字符串。
- **低权 UI→高权服务**：发送者认可与敏感 action 授权是否独立？
- **远端数据→renderer→bridge**：来源、frame、窗口、导航变化后权限是否仍成立？
- **取消/退出→重试**：批准过期或换账户后，队列是否沿用旧身份？

半条链按实际证据描述：任意文件写不自动等于 RCE；OAST 回连不自动等于命令执行；用户修改自己的配置不自动等于提权。

## 3. 账号、权益和缓存状态矩阵

| 状态变化 | 对照 | 观察内容 |
|---|---|---|
| A 退出→B 登录 | 独立 A/B canary | UI、数据库、网络请求分别属于谁 |
| 在线撤权→离线→重连 | 有权时 vs 撤权后 | 服务端、队列、缓存各自是否复核 |
| 试用→到期 | 合法免费体验 vs 到期测试权益 | 功能 API 与 worker 各自授权 |
| 企业认证/套餐闸 | 测试身份、元数据、可回滚动作 | 是否只限制前端；缺夹具记 blocked |
| 设备 A→B | 授权迁移 vs 未授权复制 | 凭据/许可证是否绑定正确主体 |
| 备份→恢复 | 当前角色 vs 备份时角色 | 是否恢复旧权限且未经重验 |
| 更新→回滚 | 新版修复 vs 允许的旧版 | 缓存/迁移是否复活旧授权 |
| 远控批准→撤销 | 自有会话和固定窗口 | 屏幕、剪贴板、传输各自失效时间 |

UI 按钮变亮不等于权益发放；对自有测试订单/对象做最小可逆状态验证。缺实名资格不能代替服务端边界验证，也不应伪造真实身份材料。

## 4. 解析器：结构化样本与受控观测

入口可能是下载、选中、打开、后台索引；分别记录处理身份与用户交互条件。

适合本地 harness 的变体：

- 结构：缺字段、额外字段、重复字段、顺序、嵌套、跨字段计数与实际长度不一致。
- 类型：空值、空数组、数值边界、长度单位、编码声明与正文不同；一次改一个约束。
- 归档：条目路径、链接、重复条目、独立大小与汇总大小、恢复失败后的部分文件。
- 协议：分帧/重组、边界、重复消息、乱序、取消后到达、过期序号；先依据正常帧/schema。
- 生命周期：初始化→解析→取消→清理→复用，关注对象销毁后的异步回调。

harness 调实际 parser/包装层并重置状态，只载测试输入，无账号/外网依赖。设 wall time、单输入超时、内存/输出限制，保留失败样本与 stderr。不拿“进程没退出”当解析成功。

下例仅用于**已经构建的本地 libFuzzer 测试程序**；语料与产物目录在任务目录中建立，不对发行客户端或远端服务运行：

```sh
./parser_fuzz ./corpus -max_total_time=60 -timeout=2 -rss_limit_mb=512 -artifact_prefix=./artifacts/
```

预算要高于正常处理开销，避免超时假阳性。参数与模型依据 [libFuzzer 文档](https://llvm.org/docs/LibFuzzer.html)。

处理顺序：稳定重现→最小化→按栈/根因去重→核对发行版本可达性→确认权限和交互前提。关闭沙箱、管理员调试或插桩版行为不能直接代表发行环境。

## 5. 调试/Hook 用于定位，不代替漏洞证据

- 有源码优先在入口、校验、对象解析、sink 加日志/断点，用 correlation id 串联。
- 无源码先缩到模块/接口，再观察参数、返回值、线程和栈；不全进程输出字符串/凭据。
- 改返回值、管理员注入或禁用签名后的结果只是改造环境；恢复后用普通调用者复核。
- 跟踪异步线程、队列、IPC reply、缓存和 fallback；一条正常路径 trace 不覆盖错误处理。
- Hook 签名/编码函数可辅助理解报文，后端漏洞仍需要独立请求及对象权限证据。

## 6. 可复用 case 卡片

每条候选至少保存以下字段，证据文件落任务目录：

```yaml
case_id: pc-example-01
platform: windows
product_version: observed-build
sample_sha256: recorded-in-artifact-index
entry: document-preview
attacker_precondition: external-file-opened-by-test-user
caller_identity: standard-test-user
boundary: renderer-to-host-broker
source: test-document-field
normalization: recorded-parser-chain
authorization_check: recorded-check-or-missing-check
sink: observed-host-operation
baseline_ref: evidence/baseline.json
variant_ref: evidence/variant.json
expected: rejected-outside-test-object-scope
actual: pending
coverage_status: testing
finding_status: candidate
validation_level: static
blocker: null
cleanup_ref: null
```

`coverage_status`: pending/testing/tested/blocked/not_applicable。
`finding_status`: candidate/source-confirmed/reproduced/not_reproduced。未完成项同时保留 `blocker`、`recovery_condition` 与 `next_step`；`evidence_refs` 汇总请求/响应/本地日志，影响分 `actual_effect`、`conditional_impact`、`validation_level`。字段与 SKILL.md 共用，不让 `status` 混用覆盖与漏洞状态。
`validation_level`: static/local_harness/client/backend。

复现后更新 actual、实际身份和引用；模板路径不是证据。修复/重启/撤权/升级后按相关状态重跑正常与拒绝路径，确认恢复后对象和权限一致。
