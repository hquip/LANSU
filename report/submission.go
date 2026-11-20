package report

import (
	"fmt"
	"lansu/research"
	"regexp"
	"strconv"
	"strings"
)

var reportStep = regexp.MustCompile(`(?i)^(?:步骤\s*|step\s*)([0-9]+)\s*[:：.、-]?`)

// ValidateSubmissionMarkdown checks report structure, never vulnerability truth.
// Confirmation and evidence versions remain enforced by the server transaction.
func ValidateSubmissionMarkdown(markdown string) error {
	headings := map[string]int{}
	step := 0
	stepImage := false
	inPoc := false
	fence := ""
	lastSection := -1
	normalize := func(s string) string {
		s = strings.ReplaceAll(s, " ", "")
		s = strings.ReplaceAll(s, "（", "(")
		return strings.ToLower(strings.ReplaceAll(s, "）", ")"))
	}
	expected := map[string]int{}
	sections := research.ReportSections
	pocHeading := "漏洞复现步骤（POC）"
	if strings.Contains(markdown, "## 漏洞报告标题") {
		sections = research.ProductReportSections
		pocHeading = "1、漏洞技术细节"
	}
	for i, name := range sections {
		expected[normalize(name)] = i
	}
	for _, line := range strings.Split(strings.ReplaceAll(markdown, "\r\n", "\n"), "\n") {
		if fence != "" {
			if closesMarkdownFence(line, fence) {
				fence = ""
			}
			continue
		}
		if marker := markdownFence(line); marker != "" {
			fence = marker
			continue
		}
		match := markdownHeading.FindStringSubmatch(line)
		if match != nil && len(match[1]) == 2 {
			if inPoc && step > 0 && !stepImage {
				return fmt.Errorf("步骤 %d 缺少实际截图引用", step)
			}
			inPoc = normalize(match[2]) == normalize(pocHeading)
			if index, ok := expected[normalize(match[2])]; ok {
				if headings[normalize(match[2])] > 0 || index <= lastSection {
					return fmt.Errorf("报告章节重复或顺序不符合当前模板")
				}
				headings[normalize(match[2])]++
				lastSection = index
			}
		}
		if inPoc && match != nil && len(match[1]) >= 3 {
			if item := reportStep.FindStringSubmatch(match[2]); item != nil {
				if step > 0 && !stepImage {
					return fmt.Errorf("步骤 %d 缺少实际截图引用", step)
				}
				n, _ := strconv.Atoi(item[1])
				if n != step+1 {
					return fmt.Errorf("复现步骤需从 1 连续编号")
				}
				step = n
				stepImage = false
			}
		}
		if inPoc && step > 0 && markdownImage.MatchString(line) {
			stepImage = true
		}
	}
	if fence != "" {
		return fmt.Errorf("请求代码块未闭合")
	}
	if inPoc && step > 0 && !stepImage {
		return fmt.Errorf("步骤 %d 缺少实际截图引用", step)
	}
	for _, name := range sections {
		if headings[normalize(name)] == 0 {
			return fmt.Errorf("请按 vuln-report-skill 模板更新报告，缺少章节：%s", name)
		}
	}
	if step == 0 {
		return fmt.Errorf("漏洞复现步骤（POC）需包含编号 Step/步骤及实际截图")
	}
	return nil
}
