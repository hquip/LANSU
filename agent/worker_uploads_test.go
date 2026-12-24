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

func TestCrossIntentSharedDirectoryRoundTrip(t *testing.T) {
	base := t.TempDir()
	taskDir := filepath.Join(base, "tasks", "11")

	// Intent 1 starts, writes triage result into its shared/ dir, and finishes.
	intent1 := ensureRunDir(base, 11, 6801)
	triageDir := filepath.Join(intent1, "shared", "triage")
	if err := os.MkdirAll(triageDir, 0o755); err != nil {
		t.Fatal(err)
	}
	payload := []byte(`{"hosts":240,"ok":true}`)
	if err := os.WriteFile(filepath.Join(triageDir, "probe_results.json"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	syncIntentSharedBackToTask(taskDir, intent1)

	// Task shared/ now holds the promoted file.
	taskSharedFile := filepath.Join(taskDir, "shared", "triage", "probe_results.json")
	if got, err := os.ReadFile(taskSharedFile); err != nil || string(got) != string(payload) {
		t.Fatalf("shared file not promoted back to task dir: err=%v got=%q", err, string(got))
	}

	// Intent 2 starts and automatically receives shared/triage/probe_results.json.
	intent2 := ensureRunDir(base, 11, 6842)
	got2, err := os.ReadFile(filepath.Join(intent2, "shared", "triage", "probe_results.json"))
	if err != nil || string(got2) != string(payload) {
		t.Fatalf("intent 2 missing shared file: err=%v got=%q", err, string(got2))
	}

	sharedNames := listTaskSharedNames(base, 11)
	if len(sharedNames) != 1 || sharedNames[0] != "triage/probe_results.json" {
		t.Fatalf("unexpected shared names: %v", sharedNames)
	}
	notice := taskSharedReadyNotice(sharedNames, true)
	if !strings.Contains(notice, "shared/triage/probe_results.json") || !strings.Contains(notice, "/workspace/shared/") {
		t.Fatalf("unexpected shared notice: %q", notice)
	}
}

