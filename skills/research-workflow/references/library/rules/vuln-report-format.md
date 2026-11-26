> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 报告技能入口与项目输出约定

报告准入、定级、写作、版式、查重、受理评审以及更新/驳回处理，统一只用 **[report 技能](../skills/report/SKILL.md)** 及其同目录 `template.docx` 与 `render_report.py`。不再维护多平台 `src-report-template` 栏目库。

## 输出路径与防杂乱硬规

1. **直接出干净正式 DOCX**：确认漏洞准备出稿时，直接用 `python -X utf8 <框架根>/.claude/skills/report/render_report.py <report.json> <报告名.docx> --base-dir <任务报告目录>` 生成干净 DOCX。
2. **默认输出目录**：用户显式指定的目录优先；未指定时，最终 DOCX 直接落 `%USERPROFILE%\Desktop\SRC报告`（本机 `C:\Users\baisha\Desktop\SRC报告`），原始截图与 `report.json` 留在各自任务的 `报告/` 目录。
3. **禁止建垃圾子夹与杂文件**：
   - **禁止**新建 `草稿/`、`_drafts/`、`补天格式/`、`NCC格式/`、`信息级评估/` 等平行子目录；
   - **禁止**给正常报告加 `【待复核草稿】` 文件名前缀、页眉或首页水印；
   - **禁止**在最终报告目录堆 `交付说明.md`、`交付清单.md` 或同名 `.md` 副本（最终交付物只放 `.docx`）。
4. 若用户当次明确提供了某个特定外部 `.docx` 模板并要求套用，仅按当次指令就地生成，不在框架内另建长期平台目录。

## 查重与原始证据

- 查重时将当前进程的 `DEDUP_CORPUS` 指向已确认的历史报告库（默认 `%USERPROFILE%\Desktop\SRC报告`）；空库按工具提示记为未取得查重判定。不要为查重读取其它任务的会话目录。
- 任务账本、已有报告和受保护原始证据（抓包、截图、源码、复现记录）留在原任务，不作为临时文件删除；报告内请求、响应与截图必须来自真实原始材料，未知不编造。

## 确认即刻固证

`finding_status` 变为 `source-confirmed`/`reproduced` 的当轮就把原始 HTTP、截图或 DNSLog 回连落到任务 `报告/shots/` 或 `{名}_dig/frozen/<case-id>/`，并用 `bin/research/ledger-write.mjs … freeze-evidence` 登记。无回显 SSRF/OOB/盲打以 DNSLog 查询页、时间差分表和原始响应为等价证据，见 [report 技能](../skills/report/SKILL.md)「无回显等价证据」。
