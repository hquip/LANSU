package report

import (
	"archive/zip"
	"bytes"
	"io"
	"lansu/research"
	"strings"
	"testing"
)

func reportFixture(sections []string) string {
	var out strings.Builder
	for _, section := range sections {
		out.WriteString("## " + section + "\n本地验证夹具。\n")
		if strings.Contains(section, "（POC）") || strings.Contains(section, "漏洞技术细节") {
			out.WriteString("### Step 1：读取受控对象\n已保存的原始请求与结果。\n![实际截图](proof.png)\n")
		}
	}
	return out.String()
}
func TestSubmissionSectionsStepEvidenceAndProductVariant(t *testing.T) {
	valid := reportFixture(research.ReportSections)
	if err := ValidateSubmissionMarkdown(valid); err != nil {
		t.Fatal(err)
	}
	product := reportFixture(research.ProductReportSections)
	if err := ValidateSubmissionMarkdown(product); err != nil {
		t.Fatal("product variant rejected", err)
	}
	for _, bad := range []string{strings.ReplaceAll(valid, "## 漏洞危害", "## 缺少章节"), strings.ReplaceAll(valid, "![实际截图](proof.png)", ""), strings.ReplaceAll(valid, "Step 1", "Step 2"), valid + "\n## 漏洞名称\n重复", strings.ReplaceAll(valid, "### Step 1", "~~~\n### Step 1")} {
		if ValidateSubmissionMarkdown(bad) == nil {
			t.Fatal("incomplete report passed", bad)
		}
	}
	// An image-looking string inside a request block is never screenshot evidence.
	bad := strings.Replace(valid, "![实际截图](proof.png)", "~~~http\n![实际截图](proof.png)\n~~~", 1)
	if ValidateSubmissionMarkdown(bad) == nil {
		t.Fatal("code block faked image evidence")
	}
}
func TestDOCXUsesActualTemplateStylesAndDropsPrivateParts(t *testing.T) {
	raw, err := research.ReportTemplateBytes()
	if err != nil {
		t.Fatal(err)
	}
	original, err := zip.NewReader(bytes.NewReader(raw), int64(len(raw)))
	if err != nil {
		t.Fatal(err)
	}
	var expected []byte
	for _, entry := range original.File {
		if entry.Name == "word/styles.xml" {
			f, _ := entry.Open()
			expected, _ = io.ReadAll(f)
			f.Close()
		}
	}
	var output bytes.Buffer
	request := "GET /item?x=a%20b HTTP/1.1\nHost: fixture.local\nX-Test:  a:b  "
	if err = WriteDOCX(&output, "fixture", "## 漏洞描述\n~~~http\n"+request+"\n~~~", nil); err != nil {
		t.Fatal(err)
	}
	rendered, err := zip.NewReader(bytes.NewReader(output.Bytes()), int64(output.Len()))
	if err != nil {
		t.Fatal(err)
	}
	matched := false
	for _, entry := range rendered.File {
		if strings.HasPrefix(entry.Name, "docProps/") || strings.HasPrefix(entry.Name, "customXml/") {
			t.Fatal("old metadata/private parts copied", entry.Name)
		}
		file, _ := entry.Open()
		body, _ := io.ReadAll(file)
		file.Close()
		if entry.Name == "word/styles.xml" {
			matched = bytes.Equal(expected, body)
		}
		if entry.Name == "word/document.xml" {
			for _, token := range []string{`w:pStyle w:val="4"`, `w:w="12240"`, "X-Test:  a:b  ", "Consolas"} {
				if !strings.Contains(string(body), token) {
					t.Fatal("template or evidence altered", token)
				}
			}
		}
	}
	if !matched {
		t.Fatal("export used invented styles instead of actual template")
	}
}
