package research

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

const ReportTemplateSource = "https://github.com/v-yun/vuln-report-skill"
const ReportTemplateCommit = "2a61c05510ba9133cd690226c30d5172b233f3e6"

var ReportSections = []string{"漏洞名称", "漏洞等级", "漏洞类型", "漏洞影响资产", "漏洞URL", "漏洞描述", "漏洞复现步骤（POC）", "漏洞危害", "修复建议"}
var ProductReportSections = []string{"漏洞报告标题", "漏洞发现时间", "漏洞技术类型", "漏洞描述", "漏洞危害", "漏洞厂商全称", "已知受影响产品及版本", "互联网资产证明", "1、漏洞技术细节", "2、复现证明", "3、修复方案", "4、备注"}

func ReportTemplateBytes() ([]byte, error) {
	return helperSources.ReadFile("sources/skills/report/template.docx")
}
func ReportTemplateInfo() map[string]any {
	raw, _ := ReportTemplateBytes()
	hash := sha256.Sum256(raw)
	return map[string]any{"id": "vuln-report-skill", "source_url": ReportTemplateSource, "commit": ReportTemplateCommit, "template_sha256": hex.EncodeToString(hash[:]), "sections": ReportSections, "product_sections": ProductReportSections, "skill": "vulnerability-report", "template_file": "template.docx", "download_url": "/api/research/report-template.docx", "layout": "上游 template.docx 样式；Heading 2 章节、Heading 3 步骤、黑色正文、内嵌截图", "step_requirements": []string{"操作上下文", "真实请求或执行证据", "结果与结论", "任务内实际截图"}, "export_tool": "export_finding_docx", "prepare_assets_tool": "prepare_report_template", "automatic_submission": false}
}

// PrepareReportTemplate copies only the pinned trusted package into this task.
// It never executes a helper, accesses the network or removes original evidence.
func PrepareReportTemplate(root *os.Root) (string, error) {
	prefix := "reports/template-assets/" + ReportTemplateCommit
	err := fs.WalkDir(helperSources, "sources/skills/report", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel("sources/skills/report", path)
		if err != nil || !filepath.IsLocal(rel) {
			return errors.New("invalid report asset")
		}
		target := filepath.Join(prefix, rel)
		raw, err := helperSources.ReadFile(path)
		if err != nil {
			return err
		}
		if err = root.MkdirAll(filepath.Dir(target), 0700); err != nil {
			return err
		}
		file, err := root.OpenFile(target, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if os.IsExist(err) {
			old, e := root.ReadFile(target)
			if e == nil && bytes.Equal(old, raw) {
				return nil
			}
			return errors.New("report assets changed; restore the pinned asset directory")
		}
		if err != nil {
			return err
		}
		_, err = file.Write(raw)
		closeErr := file.Close()
		if err != nil {
			return err
		}
		return closeErr
	})
	return filepath.ToSlash(prefix), err
}
