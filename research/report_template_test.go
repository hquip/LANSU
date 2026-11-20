package research

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSinglePinnedReportTemplateAndScopedAssets(t *testing.T) {
	raw, err := ReportTemplateBytes()
	if err != nil || len(raw) == 0 {
		t.Fatal("missing DOCX template", err)
	}
	mirrored, err := os.ReadFile(filepath.Join("..", "skills", "research-workflow", "references", "library", "skills", "report", "template.docx"))
	if err != nil || !bytes.Equal(raw, mirrored) {
		t.Fatal("embedded template differs from skill assets", err)
	}
	info := ReportTemplateInfo()
	if info["id"] != "vuln-report-skill" || info["commit"] != ReportTemplateCommit || len(info["template_sha256"].(string)) != 64 || info["automatic_submission"] != false {
		t.Fatal("template provenance missing")
	}
	count := 0
	for _, item := range SourceCatalog() {
		if strings.Contains(item["path"], "src-report-template") || strings.Contains(item["path"], "/references/programs/") {
			t.Fatal("retired platform assets remain", item["path"])
		}
		if item["status"] == "native_report_template" {
			count++
		}
	}
	if count != 1 {
		t.Fatal("multiple report template choices", count)
	}
	dir := t.TempDir()
	root, err := os.OpenRoot(dir)
	if err != nil {
		t.Fatal(err)
	}
	defer root.Close()
	path, err := PrepareReportTemplate(root)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = PrepareReportTemplate(root); err != nil {
		t.Fatal("idempotent asset preparation", err)
	}
	for _, name := range []string{"template.docx", "SKILL.md", "LICENSE", "tools/ai_taste_check.py", "tools/dedup_check.py", "tools/submit_gate.py", "templates/submission_scope_gate_template.md"} {
		if _, err = os.Stat(filepath.Join(dir, filepath.FromSlash(path), filepath.FromSlash(name))); err != nil {
			t.Fatal("missing report package file", name, err)
		}
	}
	if err = os.WriteFile(filepath.Join(dir, filepath.FromSlash(path), "template.docx"), []byte("modified"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = PrepareReportTemplate(root); err == nil {
		t.Fatal("modified runtime assets silently accepted")
	}
}
