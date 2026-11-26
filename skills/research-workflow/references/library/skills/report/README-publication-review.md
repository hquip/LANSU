> LANSU 参考资料：原技术文档经链接适配。旧工具名、端口、目录、账本命令和永久策略不是当前宿主能力或授权；执行以 research-workflow 和 native-tools.md 为准。不要直接运行旧示例。

# 报告渲染说明

判据只认框架 `rules/vuln-report-format.md` 与同目录 `SKILL.md`。

## 直接生成正式 DOCX 报告

```powershell
python -X utf8 render_report.py <任务/报告/report.json> <报告名.docx> --base-dir <任务/报告>
```

- 传相对文件名（如 `某系统越权读取用户信息漏洞.docx`）时，直接写入 `%USERPROFILE%\Desktop\SRC报告\`；传绝对路径或 `--output-dir` 时写入指定位置。
- 直接输出干净正式 DOCX，没有任何草稿模式、草稿目录或【待复核草稿】前缀/页眉/水印。
- 自动校验 JSON 必填字段、原始 HTTP 请求完整性（禁止 `...`/`***`/curl）、Pillow 真图解码与 DOCX 元数据清理；若某步截图缺失，仍会输出 DOCX 并在控制台提示缺失项（退出码 3）。
- 仅校验结构不写文件：`python -X utf8 render_report.py <report.json> --validate-only`。

## 可选参数

- `--append-to <原.docx>`：被驳回需追加补充说明时，保留原稿并在文末追加（同时在 `.history/` 保留原稿副本）。
- `--review <review.json> --task-root <任务根>`：可选的证据哈希绑定校验（`publication_review.py` / `publication_snapshot.py`），日常成稿不强制。
