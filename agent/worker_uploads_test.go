package agent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEnsureRunDirSyncsTaskUploadsIntoIntentWorkspace(t *testing.T) {
	base := t.TempDir()
	taskUploads := filepath.Join(base, "tasks", "11", "uploads")
	if err := os.MkdirAll(taskUploads, 0o755); err != nil {
		t.Fatal(err)
	}
	name := "第三方供应商域名资产清单_终版_20261223.xlsx"
	orig := []byte("PK\x03\x04asset-sheet-payload")
	masterPath := filepath.Join(taskUploads, name)
	if err := os.WriteFile(masterPath, orig, 0o644); err != nil {
		t.Fatal(err)
	}

	intentDir := ensureRunDir(base, 11, 6775)
	copiedPath := filepath.Join(intentDir, "uploads", name)
	got, err := os.ReadFile(copiedPath)
	if err != nil {
		t.Fatalf("expected upload copied into intent dir %s: %v", copiedPath, err)
	}
	if string(got) != string(orig) {
		t.Fatalf("copied upload content mismatch: got %q want %q", string(got), string(orig))
	}

	// Mutating the intent copy must NOT mutate the shared task master file.
	if err := os.WriteFile(copiedPath, []byte("mutated-by-worker"), 0o644); err != nil {
		t.Fatal(err)
	}
	masterAfter, err := os.ReadFile(masterPath)
	if err != nil || string(masterAfter) != string(orig) {
		t.Fatalf("intent mutation leaked into task master upload: err=%v got=%q", err, string(masterAfter))
	}

	names := listTaskUploadNames(base, 11)
	if len(names) != 1 || names[0] != name {
		t.Fatalf("listTaskUploadNames mismatch: %v", names)
	}
	notice := taskUploadsReadyNotice(names, true)
	if !strings.Contains(notice, "/workspace/uploads/") || !strings.Contains(notice, "uploads/"+name) {
		t.Fatalf("unexpected sandbox upload notice: %q", notice)
	}
}
