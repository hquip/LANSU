> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# SSRF 资源场景：业务格式、内部引用与触发

适用于图片抓取、文件上传/导入、预览、转换、查看、下载及媒体处理。先从真实调用点/schema、正常操作或局部源码确认输入契约，再选择有效资源；按 [官方选靶规则](ssrf-proof-target.md) 选验证目的地。没有通用文件能保证外联，格式错误也不能独立证明没有请求能力。

## 1. 从业务分流

`正常有效输入 → 被接受的真实格式 → 实际支持的引用 → 消费者 → 触发阶段 → 请求观察与产物`

| 场景 | 正常基线与输入方式 | 引用、消费者与触发 |
|---|---|---|
| 头像/商品图/分享图/图片代理 | 真实可解码图片；`direct_url` 时分别核路径后缀、MIME、实际字节、尺寸和解码 | 图片代理/缩略图 worker 在首次展示或生成新尺寸时取图；PNG 夹具用于格式基线 |
| Office/PPTX 预览、转换、查看或下载 | 有效文档包及正常产物；文件内部引用用 `file_reference` | PPTX 可用 DrawingML linked-image 外部关系做单一对照；转换器是否取图仍需实际支持和触发证据。超链接、备注中的 URL 字符串不等于自动请求 |
| 旧版 PPT、其它 Office 格式 | 各自真实基线和解析器 | `.ppt` 与 `.pptx` 不同，不能换后缀伪装。框架不生成旧 PPT；用真实、当前已获准的基线/转换器核验，不把 PPTX 支持推广到全部 Office |
| PDF 上传/解析/预览 | 框架生成可打开、含可见文本的一页 PDF 基线 | 当前 PDF 夹具没有外部引用机制。HTML→PDF 是 HTML/子资源由渲染器消费的另一输入场景，不能把 PDF 中普通 URL 文本当自动取资源 |
| MP4 导入/转码/抽帧 | 框架生成真实可解码单帧 MP4，含完整媒体轨道和编码数据 | 当前 MP4 是自包含基线；普通 URL 元数据不等于外部请求。不能把 HLS 改名 `.mp4` 或用空 `ftyp` 头冒充视频 |
| HLS/DASH 拉流/转码 | 合法清单和对应有效媒体；`remote_manifest` | 需消费者支持并选中资源后才可能取分片/初始化段等；框架 HLS `.m3u8` 只声明一个已记录 HTTP(S) 资源。DASH 按实际 schema 另取真实基线，不套 HLS 夹具 |
| HTML/SVG/CSS/字体/XML/其它解析器 | 依实际消费者选择最小有效输入 | 顶层与子资源、相对基址、不同加载器、浏览器和服务器分别核实；未被使用的引用不证明消费者已处理 |

文件上传的后缀/MIME约束作用于载体文件；内部资源的完整 URL 是另一项输入，不把 `.pptx/.pdf/.mp4` 后缀要求套到官方内部目的地上。正常业务基线可使用产品允许的自有资源；正式验证仍优先官方设施。固定官方 `/ssrf` 及其 query 不任意追加 `.png/.pptx`、参数或换成自备接收端；不兼容时查官方适用设施/明确允许变体或记录该分支局限。

## 2. 记录能改变判断的映射

沿用既有 case，在 `investigation.resource_scenario` 记录场景；不复制凭据或创建另一套报告。

| 记录 | 字段与证据 |
|---|---|
| 正常输入与载体 | `business_action` 取 `upload/import/preview/convert/view/download/publish/retry`；`resource_type`、`carrier_format`、`carrier_name`（basename），以及 `requirements_ref/normal_baseline_ref` |
| 输入方式 | `input_mode` 为 `direct_url/file_reference/remote_manifest`；必要时 `input_requirements` 记实际后缀/MIME/解码要求及 `supported_reference_kinds`，不凭扩展名猜支持 |
| 内部目的地 | `supported_reference_kind/reference_support_ref` 记实际引用类型和解析器支持依据。`ssrf_validation.actual_target` 是真正被引用的完整目的地，来自任务 `资产/ssrf-policy.json`，不是上传载体/下载产物的 URL |
| 消费者与阶段 | `consumer` 为 `server/worker/browser/desktop/third_party/unknown`；`trigger_ref/attribution_ref` 关联预览、转换、查看、下载等真实动作与请求者；归因依据可来自正常基线、后端数据流或worker记录，不要求先证实测试外联才规划；worker 可补 `job_ref/terminal_ref` |
| 请求与产物 | `network_observation_ref` 与 `output_ref` 分开；映射提交对象/job → 原载体 → 内部引用 → 实际消费者 → 缩略图/PDF/视频/下载产物。回包只给链接不说明服务器取资源 |

使用纯函数 `planSsrfConsumerScenario(targetPlan, scenario)`（`bin/research/ssrf-consumer-plan.mjs`，无 CLI）整理下一步：缺正常业务/格式依据为 `needs_business_baseline`；内部引用支持未知为 `needs_reference_support`；缺触发/归因为 `needs_trigger_evidence`。`browser/desktop` 仅记 `observation_only`；`third_party/unknown` 继续归因，不能写成目标服务器。`ready` 仅表示有依据的服务端/worker验证计划准备好，不证明请求、SSRF或SRC接收。

直接 URL 的资源后缀/MIME/解码观察可继续用 `planSsrfResourceProbe(targetPlan, requirements)`；文件/清单场景另核载体及引用。所有离线计划均不发网络请求，也不认证引用材料的真实性。

官方目标的 HTTP 方法与 URL 一起保留；消费者计划输出 `target_method/request_method`。场景顶层 `request_method` 由已有格式/调用或正常基线说明；直接URL与其它未知引用机制缺方法时进入 `needs_business_baseline`，已知PPTX图片外链/HLS分片可推得GET。不能把官方POST要求改成GET。当前 PPTX 图片外链、HLS 分片引用无法表达指定 POST/请求体，夹具 CLI 对非 GET 目标返回 `reference_target_method_unsupported`；其它官方用法仍须逐项阅读对应 `requirements_ref`，不因地址相同就认定兼容。

## 3. 生成本地兼容夹具

只向已有任务过程目录新增文件，输出名必须与实际格式一致；既有文件不覆盖。未指定 `--format` 时按输出后缀推断；可生成 `.png/.pptx/.pdf/.mp4` 基线，PDF 的可配置文本只接受可打印 ASCII。带内部引用的 `.pptx/.m3u8` 必须给当前任务的 `--policy/--src-id`，由选靶计划原样取得完整 URL：

```powershell
node bin/research/ssrf-resource-fixture.mjs --task-root '<已有任务根>' --output '<过程目录>/baseline.png'
node bin/research/ssrf-resource-fixture.mjs --task-root '<已有任务根>' --output '<过程目录>/baseline.pptx'
node bin/research/ssrf-resource-fixture.mjs --task-root '<已有任务根>' --output '<过程目录>/linked.pptx' --policy '资产/ssrf-policy.json' --src-id '<当前SRC标签>'
node bin/research/ssrf-resource-fixture.mjs --task-root '<已有任务根>' --output '<过程目录>/playlist.m3u8' --policy '资产/ssrf-policy.json' --src-id '<当前SRC标签>'
```

`--reference-target` 只用于核对已记录的实际目的地，不能绕过策略另选任意 URL。生成器不部署接收设施、不发目标请求、不自动上传，也不带宏/XXE/OLE/脚本。格式通过只确认本地夹具；仍需取得真实调用、消费者支持、触发和输出证据。

若已有可归因请求，之后 UI/解码/转换失败也保留该网络观察。DNS、HTTP、官方响应/FLAG、解码、worker终态、产物、实际越界及SRC审核分别记录；正常外联不自动是漏洞，无回连不直接记整类安全。

格式依据与细节：[Open XML 外部关系](https://learn.microsoft.com/en-us/dotnet/api/documentformat.openxml.packaging.externalrelationship?view=openxml-3.0.1)、[DrawingML Blip 的链接属性](https://learn.microsoft.com/en-us/dotnet/api/documentformat.openxml.drawing.blip.link?view=openxml-3.0.1)、[HLS RFC 8216](https://www.rfc-editor.org/rfc/rfc8216.html)；入口补漏见主技能 `ssrf-surfaces.md`，持续推进见 [feature-deep-investigation.md](feature-deep-investigation.md)。
