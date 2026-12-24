package server

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCollectAndStageTaskUploadsFromSessionAndDrafts(t *testing.T) {
	workDir := t.TempDir()

	// Session upload with Chinese filename (mirrors conv-139 on .220).
	sessDir := filepath.Join(workDir, "sessions", "conv-139", "uploads")
	if err := os.MkdirAll(sessDir, 0o755); err != nil {
		t.Fatal(err)
	}
	xlsxName := "第三方供应商域名资产清单_终版_20261223.xlsx"
	xlsxBytes := []byte("PK\x03\x04fake-xlsx-content")
	if err := os.WriteFile(filepath.Join(sessDir, xlsxName), xlsxBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Staging draft upload referenced in task description.
	draftDir := filepath.Join(workDir, "drafts", "draft-42", "uploads")
	if err := os.MkdirAll(draftDir, 0o755); err != nil {
		t.Fatal(err)
	}
	csvName := "scope-extra.csv"
	csvBytes := []byte("domain,port\nexample.test,443\n")
	if err := os.WriteFile(filepath.Join(draftDir, csvName), csvBytes, 0o644); err != nil {
		t.Fatal(err)
	}

	// Empty file should be skipped.
	if err := os.WriteFile(filepath.Join(sessDir, "empty.txt"), nil, 0o644); err != nil {
		t.Fatal(err)
	}

	desc := "请解析 /opt/lansu/data/drafts/draft-42/uploads/scope-extra.csv 与会话附件"
	refs := collectStageableTaskUploads(workDir, "conv-139", desc)
	names := stagedUploadNames(refs)
	if len(names) != 2 {
		t.Fatalf("expected 2 stageable uploads, got %v", names)
	}
	if names[0] != csvName || names[1] != xlsxName {
		t.Fatalf("unexpected sorted upload names: %v", names)
	}

	dir := stagedUploadsDirective(names)
	if !strings.Contains(dir, "uploads/"+xlsxName) || !strings.Contains(dir, "/workspace/uploads/") {
		t.Fatalf("directive missing expected sandbox paths: %q", dir)
	}

	copied := stageTaskUploads(workDir, "11", refs)
	if len(copied) != 2 {
		t.Fatalf("expected 2 copied uploads, got %v", copied)
	}
	gotXlsx, err := os.ReadFile(filepath.Join(workDir, "tasks", "11", "uploads", xlsxName))
	if err != nil || string(gotXlsx) != string(xlsxBytes) {
		t.Fatalf("staged xlsx mismatch: err=%v got=%q", err, string(gotXlsx))
	}
	gotCSV, err := os.ReadFile(filepath.Join(workDir, "tasks", "11", "uploads", csvName))
	if err != nil || string(gotCSV) != string(csvBytes) {
		t.Fatalf("staged csv mismatch: err=%v got=%q", err, string(gotCSV))
	}

	// Traversal attempts in text must not pull outside files.
	outsideRefs := collectStageableTaskUploads(workDir, "", "/opt/lansu/data/sessions/../etc/uploads/passwd")
	if len(outsideRefs) != 0 {
		t.Fatalf("traversal reference should yield 0 refs, got %+v", outsideRefs)
	}
}
