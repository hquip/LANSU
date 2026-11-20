package agentcore

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRestorePatchBackupRejectsMetadataDataFileTraversal(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	tool := workspaceTool{Root: root}
	id := "patch-20260831-120000.000000000"
	target := filepath.Join(root, "target.txt")
	if err := os.WriteFile(target, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("outside-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := tool.patchBackupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	traversal, err := filepath.Rel(dir, secret)
	if err != nil {
		t.Fatal(err)
	}
	meta := patchBackupMeta{ID: id, Path: "target.txt", File: traversal, CreatedAt: time.Now().UTC()}
	body, err := json.Marshal(meta)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, id+".json"), body, 0o600); err != nil {
		t.Fatal(err)
	}

	if _, err := tool.restorePatchBackup(id); err == nil || !strings.Contains(err.Error(), "invalid data file") {
		t.Fatalf("restore accepted traversing metadata file: %v", err)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "keep" {
		t.Fatalf("traversal content was restored: %q", got)
	}
}

func TestPatchBackupAndShellLogRejectSymlinkedAgentDirectory(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, ".agent")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}

	tool := workspaceTool{Root: root}
	if _, err := tool.savePatchBackup("target.txt", "content", "test"); err == nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		t.Fatalf("patch backup accepted symlinked .agent: %v", err)
	}
	shellTool := &ShellStartTool{workspaceTool: tool}
	if _, file, err := shellTool.createShellLog("shell-test"); err == nil || file != nil || !strings.Contains(strings.ToLower(err.Error()), "symlink") {
		if file != nil {
			_ = file.Close()
		}
		t.Fatalf("shell log accepted symlinked .agent: file=%v err=%v", file, err)
	}
	if _, err := os.Stat(filepath.Join(outside, "xbai")); !os.IsNotExist(err) {
		t.Fatalf("state directory was created outside workspace: %v", err)
	}
}

func TestRestorePatchBackupRejectsSymlinkedDataFile(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	tool := workspaceTool{Root: root}
	id := "patch-20260831-130000.000000000"
	dir := tool.patchBackupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "target.txt"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	secret := filepath.Join(outside, "secret.txt")
	if err := os.WriteFile(secret, []byte("outside-secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(secret, filepath.Join(dir, id+".bak")); err != nil {
		t.Skipf("symlink creation unavailable: %v", err)
	}
	meta := patchBackupMeta{ID: id, Path: "target.txt", File: id + ".bak", CreatedAt: time.Now().UTC()}
	body, _ := json.Marshal(meta)
	if err := os.WriteFile(filepath.Join(dir, id+".json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := tool.restorePatchBackup(id); err == nil || !strings.Contains(strings.ToLower(err.Error()), "non-symlink") {
		t.Fatalf("restore accepted symlinked data file: %v", err)
	}
}
