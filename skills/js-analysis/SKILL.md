---
name: js-analysis
description: 完整分析提供的 JavaScript、Source Map 和已抓脚本，梳理模块、接口、鉴权及来源到消费者的数据流，保留证据与覆盖范围。
---

# js-analysis

先确认用户要求、输入来源和验收条件。以当前工作区文件和已有采集记录为首选，不为普通静态分析重新访问目标。

独立聊天和普通文件委派可用 `analyze_js_files(paths=[...])` 生成离线AST索引，随后按返回路径用Read读取manifest、索引和原文分片。此模式只处理当前会话工作区中的文件，不执行脚本，不为此安装依赖。

协作材料提供 `lansu-js-analysis/v1` 清单时，先调用 `inspect_js_material(part=bundle)`；单个小来源可一次取得完整清单、AST和原文，`bundle_available=true` 后不重复读取相同内容。`bundle_available=false` 时，改用 `part=manifest`，沿 `next_offset` 读清单；按 `source_id` 用 `part=inventory` 查完整AST索引，用 `part=source` 读取重点原文并续读。分片用于存储完整性，AST按整个来源解析，不分别解析可能截断函数的存储分片。只对已经保存的模块和 Source Map 建立关系，读取映射内实际提供的 sourcesContent；`missing/ambiguous` 交回执行者补材料，不猜测补齐或直接联网。

严格遵守本次清单内的JSON交付契约。逐项填写所有来源及SHA256，接口与数据流给出来源行号和 observed/inferred；每个验证任务包含入口、前提、正常对照和支持/推翻假设的观察。无候选使用空数组，缺材料使用 partial/needs_material。`analyzed` 只表示本次交付完成；实际解析字节、索引限制、原文阅读范围由平台添加到 computed_coverage。原始采集截断仍需明确披露。

- 已抓内容先 traffic_search 定位真实记录，再 traffic_get(part=response, offset, length) 分页。按 next_offset 直到 complete=true，每段最多8192字节；capture_truncated=true 时只报告已保存部分，不声称全文覆盖。
- 文件分析先确认大小和实际内容。保留文件、模块、函数、行号或正文范围等来源锚点。Source Map 只使用真实材料。
- 静态识别 imports/exports、动态加载、路由与 API、参数、鉴权、存储和敏感消费者；沿来源—转换—消费者跟踪数据。需要格式化或 AST 解析时不执行未知脚本，也不执行包安装钩子。
- 常量、字符串、指纹和危险 API 是线索；需要真实边界与效果证据才能确认漏洞。保留正常路径、替代解释和未知前置条件。
- 用户明确要求验证时遵守当前范围和平台采集方式，不自动扩大主机、端口、身份或路径。
- 任务内写回事实、研究记录和验证进度；独立会话输出可复核分析报告。结果说明完整读取范围、未读或缺失材料、结论依据及限制。
