package agentcore

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	agentloop "xbai/harness"
	models "xbai/scope"
)

func TestGitExtendedToolsRegistered(t *testing.T) {
	root := t.TempDir()
	reg := agentloop.NewRegistry()
	if err := RegisterWorkspaceTools(reg, root); err != nil {
		t.Fatalf("RegisterWorkspaceTools: %v", err)
	}
	for _, name := range []string{"git_status_json", "git_sync", "git_pr_summary", "git_branch_compare", "git_remote", "git_worktree", "git_tag", "git_restore"} {
		if _, ok := reg.Get(name); !ok {
			t.Fatalf("%s not registered", name)
		}
	}
}

func TestGitRemoteTagAndRestoreTools(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	runGitTest(t, root, "init")
	runGitTest(t, root, "config", "user.email", "x-bai@example.test")
	runGitTest(t, root, "config", "user.name", "X-Bai Test")
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, root, "add", "a.txt")
	runGitTest(t, root, "commit", "-m", "initial")

	remote := &GitRemoteTool{workspaceTool{Root: root}}
	if _, err := remote.Call(context.Background(), `{"action":"add","name":"origin","url":"https://example.invalid/repo.git"}`, models.Scope{}); err != nil {
		t.Fatalf("remote add: %v", err)
	}
	out, err := remote.Call(context.Background(), `{"action":"list"}`, models.Scope{})
	if err != nil {
		t.Fatalf("remote list: %v", err)
	}
	if !strings.Contains(out, "origin") {
		t.Fatalf("remote output missing origin: %q", out)
	}

	tag := &GitTagTool{workspaceTool{Root: root}}
	if _, err := tag.Call(context.Background(), `{"action":"create","name":"v0.1.0"}`, models.Scope{}); err != nil {
		t.Fatalf("tag create: %v", err)
	}
	out, err = tag.Call(context.Background(), `{"action":"list","pattern":"v0.*"}`, models.Scope{})
	if err != nil {
		t.Fatalf("tag list: %v", err)
	}
	if !strings.Contains(out, "v0.1.0") {
		t.Fatalf("tag output missing v0.1.0: %q", out)
	}

	restore := &GitRestoreTool{workspaceTool{Root: root}}
	if _, err := restore.Call(context.Background(), `{}`, models.Scope{}); err == nil {
		t.Fatal("restore without paths/all should fail")
	}
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := restore.Call(context.Background(), `{"paths":["a.txt"]}`, models.Scope{}); err != nil {
		t.Fatalf("restore path: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(root, "a.txt"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(b), "\r\n", "\n") != "one\n" {
		t.Fatalf("restore did not revert file: %q", string(b))
	}
}

func TestGitBranchCompareReportsAheadBehindAndConflictRisk(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	runGitTest(t, root, "init")
	runGitTest(t, root, "config", "user.email", "x-bai@example.test")
	runGitTest(t, root, "config", "user.name", "X-Bai Test")
	if err := os.WriteFile(filepath.Join(root, "shared.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, root, "add", "shared.txt")
	runGitTest(t, root, "commit", "-m", "initial")
	runGitTest(t, root, "checkout", "-b", "feature")
	if err := os.WriteFile(filepath.Join(root, "shared.txt"), []byte("feature\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, root, "commit", "-am", "feature change")
	runGitTest(t, root, "checkout", "master")
	if err := os.WriteFile(filepath.Join(root, "shared.txt"), []byte("master\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, root, "commit", "-am", "master change")

	tool := &GitBranchCompareTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{"base":"master","head":"feature","show_status":true}`, models.Scope{})
	if err != nil {
		t.Fatalf("branch compare: %v\n%s", err, out)
	}
	for _, want := range []string{`"ahead": 1`, `"behind": 1`, `"conflict_risk": true`, `"shared.txt"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("branch compare missing %q:\n%s", want, out)
		}
	}
}

func TestGitPRSummaryBuildsTitleBodyAndChangedFiles(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	runGitTest(t, root, "init")
	runGitTest(t, root, "config", "user.email", "x-bai@example.test")
	runGitTest(t, root, "config", "user.name", "X-Bai Test")
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, root, "add", "app.go")
	runGitTest(t, root, "commit", "-m", "initial")
	runGitTest(t, root, "checkout", "-b", "feature/pr-summary")
	if err := os.WriteFile(filepath.Join(root, "app.go"), []byte("package main\n\nfunc main() {}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, root, "commit", "-am", "add app main")

	tool := &GitPRSummaryTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{"base":"master","head":"HEAD"}`, models.Scope{})
	if err != nil {
		t.Fatalf("pr summary: %v\n%s", err, out)
	}
	for _, want := range []string{`"title": "add app main"`, `"body":`, "Compare `master...HEAD`", `"path": "app.go"`, `"ready_for_create": true`} {
		if !strings.Contains(out, want) {
			t.Fatalf("pr summary missing %q:\n%s", want, out)
		}
	}
}

func TestGitStatusJSONTool(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("git not available")
	}
	root := t.TempDir()
	runGitTest(t, root, "init")
	runGitTest(t, root, "config", "user.email", "x-bai@example.test")
	runGitTest(t, root, "config", "user.name", "X-Bai Test")
	if err := os.WriteFile(filepath.Join(root, "tracked.txt"), []byte("one\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitTest(t, root, "add", "tracked.txt")
	runGitTest(t, root, "commit", "-m", "initial")
	if err := os.WriteFile(filepath.Join(root, "tracked.txt"), []byte("two\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "new.txt"), []byte("new\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	tool := &GitStatusJSONTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{}`, models.Scope{})
	if err != nil {
		t.Fatalf("status json: %v\n%s", err, out)
	}
	if !strings.Contains(out, `"clean": false`) {
		t.Fatalf("expected dirty status: %s", out)
	}
	if !strings.Contains(out, `"path": "tracked.txt"`) || !strings.Contains(out, `"worktree": "modified"`) {
		t.Fatalf("expected tracked modification: %s", out)
	}
	if !strings.Contains(out, `"path": "new.txt"`) || !strings.Contains(out, `"worktree": "untracked"`) {
		t.Fatalf("expected untracked file: %s", out)
	}
}

func runGitTest(t *testing.T, dir string, args ...string) string {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v failed: %v\n%s", args, err, out)
	}
	return string(out)
}
