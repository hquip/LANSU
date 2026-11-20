package agentcore

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	agentloop "xbai/harness"
	models "xbai/scope"
)

func TestWorkspaceToolsReadWriteSearch(t *testing.T) {
	root := t.TempDir()
	reg := agentloop.NewRegistry()
	if err := RegisterWorkspaceTools(reg, root); err != nil {
		t.Fatalf("RegisterWorkspaceTools: %v", err)
	}
	write, ok := reg.Get("workspace_write_file")
	if !ok {
		t.Fatal("workspace_write_file not registered")
	}
	if _, err := write.Call(context.Background(), `{"path":"a/b.txt","content":"hello xbai"}`, models.Scope{}); err != nil {
		t.Fatalf("write: %v", err)
	}
	read, _ := reg.Get("workspace_read_file")
	out, err := read.Call(context.Background(), `{"path":"a/b.txt"}`, models.Scope{})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if !strings.Contains(out, "hello xbai") {
		t.Fatalf("unexpected read output: %q", out)
	}
	search, _ := reg.Get("workspace_search_text")
	out, err = search.Call(context.Background(), `{"query":"xbai"}`, models.Scope{})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if !strings.Contains(out, "a/b.txt:1") {
		t.Fatalf("unexpected search output: %q", out)
	}
}

func TestWorkspaceApplyPatchAndEnhancedSearch(t *testing.T) {
	root := t.TempDir()
	reg := agentloop.NewRegistry()
	if err := RegisterWorkspaceTools(reg, root); err != nil {
		t.Fatalf("RegisterWorkspaceTools: %v", err)
	}
	write, _ := reg.Get("workspace_write_file")
	if _, err := write.Call(context.Background(), `{"path":"main.go","content":"package main\n\nfunc main() {}\n"}`, models.Scope{}); err != nil {
		t.Fatalf("write: %v", err)
	}
	patch, ok := reg.Get("workspace_apply_patch")
	if !ok {
		t.Fatal("workspace_apply_patch not registered")
	}
	_, err := patch.Call(context.Background(), `{"path":"main.go","edits":[{"old":"func main() {}","new":"func main() { println(\"ok\") }"}]}`, models.Scope{})
	if err != nil {
		t.Fatalf("patch: %v", err)
	}
	search, _ := reg.Get("workspace_search_text")
	out, err := search.Call(context.Background(), `{"query":"PRINTLN","extensions":["go"],"case_sensitive":false,"glob":"**/*.go"}`, models.Scope{})
	if err != nil {
		t.Fatalf("search: %v", err)
	}
	if !strings.Contains(out, "main.go:3") {
		t.Fatalf("unexpected search output: %q", out)
	}
}

func TestWorkspaceListFilesFiltersAndSkipsLargeFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src", "nested"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "notes.txt"), []byte("notes\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "nested", "big.go"), []byte(strings.Repeat("x", 32)), 0o644); err != nil {
		t.Fatal(err)
	}
	list := &ListFilesTool{workspaceTool{Root: root}}
	out, err := list.Call(context.Background(), `{"path":"src","glob":"**/*.go","extensions":["go"],"max_file_bytes":16}`, models.Scope{})
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if !strings.Contains(out, "src/main.go") {
		t.Fatalf("expected main.go in filtered list: %q", out)
	}
	for _, notWant := range []string{"notes.txt", "nested/", "big.go"} {
		if strings.Contains(out, notWant) {
			t.Fatalf("filtered list should not contain %q: %q", notWant, out)
		}
	}
}

func TestPathMatchSupportsRecursiveGlobsAndRejectsInvalidPatterns(t *testing.T) {
	for _, test := range []struct {
		pattern string
		rel     string
		want    bool
	}{
		{pattern: "**/*.go", rel: "main.go", want: true},
		{pattern: "**/*.go", rel: "src/nested/main.go", want: true},
		{pattern: "src/**/*.go", rel: "src/main.go", want: true},
		{pattern: "src/**/*.go", rel: "src/nested/main.go", want: true},
		{pattern: "src/*.go", rel: "src/nested/main.go", want: false},
	} {
		got, err := pathMatch(test.pattern, test.rel)
		if err != nil || got != test.want {
			t.Errorf("pathMatch(%q, %q) = %v, %v; want %v", test.pattern, test.rel, got, err, test.want)
		}
	}
	if got, err := pathMatch("[", "main.go"); err == nil || got {
		t.Fatalf("invalid glob was accepted: got=%v err=%v", got, err)
	}
}

func TestReviewWorkspaceToolsOmitProtectedPaths(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, ".agent", "data"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		".env":               "API_KEY=do-not-send",
		".agent/data/secret": "transcript-secret",
		"credentials.json":   "{\"token\":\"do-not-send\"}",
		"src/main.go":        "package main\nfunc main() {}\n",
	}
	for name, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(root, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	reg := agentloop.NewRegistry()
	if err := RegisterCLIWorkspaceTools(reg, root, CLIProfileReview); err != nil {
		t.Fatal(err)
	}
	list, _ := reg.Get("workspace_list_files")
	out, err := list.Call(context.Background(), `{}`, models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, ".env") || strings.Contains(out, ".agent") || strings.Contains(out, "credentials.json") || !strings.Contains(out, "src/main.go") {
		t.Fatalf("review file list leaked or omitted paths: %q", out)
	}
	read, _ := reg.Get("workspace_read_file")
	out, err = read.Call(context.Background(), `{"path":".env"}`, models.Scope{})
	if err != nil || strings.Contains(out, "do-not-send") || !strings.Contains(out, "protected file omitted") {
		t.Fatalf("review read leaked protected content: out=%q err=%v", out, err)
	}
	search, _ := reg.Get("workspace_search_text")
	out, err = search.Call(context.Background(), `{"query":"do-not-send"}`, models.Scope{})
	if err != nil || strings.Contains(out, "do-not-send") || !strings.Contains(out, "protected files omitted") {
		t.Fatalf("review search leaked protected content: out=%q err=%v", out, err)
	}
	diagnose, _ := reg.Get("workspace_patch_diagnose")
	out, err = diagnose.Call(context.Background(), `{"path":".agent/data/secret","old":"transcript-secret","new":"x"}`, models.Scope{})
	if err != nil || strings.Contains(out, "transcript-secret") || !strings.Contains(out, "protected file omitted") {
		t.Fatalf("review patch diagnosis leaked protected content: out=%q err=%v", out, err)
	}
	out, err = diagnose.Call(context.Background(), `{"patch":"*** Begin Patch\n*** Update File: .env\n@@\n-API_KEY=do-not-send\n+API_KEY=x\n*** End Patch"}`, models.Scope{})
	if err != nil || strings.Contains(out, "do-not-send") || !strings.Contains(out, "protected file omitted") {
		t.Fatalf("review structured patch diagnosis leaked protected content: out=%q err=%v", out, err)
	}
}

func TestWorkspaceToolsBlockReadEscapesButCommandIsFullAccess(t *testing.T) {
	root := t.TempDir()
	read := &ReadFileTool{workspaceTool{Root: root}}
	if _, err := read.Call(context.Background(), `{"path":"../outside.txt"}`, models.Scope{}); err == nil {
		t.Fatal("expected path escape to be blocked")
	}
	run := &RunCommandTool{workspaceTool{Root: root}}
	args, err := json.Marshal(map[string]string{"command": "pwd", "working_dir": root})
	if err != nil {
		t.Fatalf("marshal command args: %v", err)
	}
	out, err := run.Call(context.Background(), string(args), models.Scope{})
	if err != nil {
		t.Fatalf("expected absolute working_dir command to run: %v", err)
	}
	if strings.TrimSpace(out) == "" {
		t.Fatal("expected command output")
	}
}

func TestWorkspaceResolveRejectsSymlinkEscape(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.WriteFile(filepath.Join(outside, "secret.txt"), []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(outside, link); err != nil {
		t.Skipf("symlink creation unavailable on this host: %v", err)
	}
	tool := workspaceTool{Root: root}
	if _, err := tool.resolve("link/secret.txt"); err == nil {
		t.Fatal("workspace resolve accepted a symlink escaping the root")
	}
}

func TestApplyPatchToolStructuredPatch(t *testing.T) {
	root := t.TempDir()
	tool := &ApplyPatchTool{workspaceTool{Root: root}}
	args := `{"patch":"*** Begin Patch\n*** Add File: a.txt\n+hello\n+world\n*** Update File: a.txt\n@@\n hello\n-world\n+xbai\n*** Update File: a.txt\n*** Move to: b.txt\n*** Delete File: b.txt\n*** End Patch"}`
	out, err := tool.Call(context.Background(), args, models.Scope{})
	if err != nil {
		t.Fatalf("Call error: %v", err)
	}
	if !strings.Contains(out, "applied patch") {
		t.Fatalf("unexpected output: %s", out)
	}
	if _, err := os.Stat(filepath.Join(root, "b.txt")); !os.IsNotExist(err) {
		t.Fatalf("b.txt should be deleted, err=%v", err)
	}
}

func TestApplyPatchToolStructuredPatchRollsBackOnFailure(t *testing.T) {
	root := t.TempDir()
	tool := &ApplyPatchTool{workspaceTool{Root: root}}
	args := `{"patch":"*** Begin Patch\n*** Add File: created.txt\n+temporary\n*** Update File: missing.txt\n@@\n-old\n+new\n*** End Patch"}`
	if _, err := tool.Call(context.Background(), args, models.Scope{}); err == nil {
		t.Fatal("expected patch failure")
	}
	if _, err := os.Stat(filepath.Join(root, "created.txt")); !os.IsNotExist(err) {
		t.Fatalf("created.txt should have been rolled back, err=%v", err)
	}
}

func TestPatchDiagnoseSuggestsCandidateContext(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("alpha\nbeta actual\ngamma\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &PatchDiagnoseTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{"path":"a.txt","old":"beta actual   "}`, models.Scope{})
	if err != nil {
		t.Fatalf("diagnose: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if got["fuzzy_trim_right"] != true {
		t.Fatalf("expected fuzzy match, got %v", got["fuzzy_trim_right"])
	}
	if !strings.Contains(fmt.Sprint(got["suggested_old"]), "beta actual") {
		t.Fatalf("expected suggested_old to include nearby line: %#v", got["suggested_old"])
	}
	if xs, ok := got["candidate_contexts"].([]any); !ok || len(xs) == 0 {
		t.Fatalf("expected candidate_contexts, got %#v", got["candidate_contexts"])
	}
	if win, ok := got["suggested_old_window"].(map[string]any); !ok || !strings.Contains(fmt.Sprint(win["text"]), "beta actual") {
		t.Fatalf("expected suggested_old_window, got %#v", got["suggested_old_window"])
	}
}

func TestApplyPatchToolStructuredPatchPreservesMatchedIndent(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte("package main\n\nfunc main() {\n    println(\"old\")\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &ApplyPatchTool{workspaceTool{Root: root}}
	args := `{"patch":"*** Begin Patch\n*** Update File: main.go\n@@\n println(\"old\")\n+println(\"new\")\n*** End Patch"}`
	if _, err := tool.Call(context.Background(), args, models.Scope{}); err != nil {
		t.Fatalf("Call error: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(root, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.Contains(got, "    println(\"new\")") {
		t.Fatalf("expected replacement to preserve indentation, got:\n%s", got)
	}
	if !strings.Contains(got, "    println(\"old\")\n    println(\"new\")") {
		t.Fatalf("expected context line followed by indented insertion, got:\n%s", got)
	}
}

func TestApplyPatchToolStructuredPatchUsesHunkHeaderAnchor(t *testing.T) {
	root := t.TempDir()
	src := "package main\n\nfunc first() {\n\tprintln(\"same\")\n}\n\nfunc target() {\n\tprintln(\"same\")\n}\n"
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &ApplyPatchTool{workspaceTool{Root: root}}
	args := `{"patch":"*** Begin Patch\n*** Update File: main.go\n@@ func target()\n-\tprintln(\"same\")\n+\tprintln(\"target\")\n*** End Patch"}`
	if _, err := tool.Call(context.Background(), args, models.Scope{}); err != nil {
		t.Fatalf("Call error: %v", err)
	}
	b, err := os.ReadFile(filepath.Join(root, "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(b)
	if !strings.Contains(got, "func first() {\n\tprintln(\"same\")") {
		t.Fatalf("first function should remain unchanged:\n%s", got)
	}
	if !strings.Contains(got, "func target() {\n\tprintln(\"target\")") {
		t.Fatalf("target function should be patched:\n%s", got)
	}
}

func TestPatchDiagnoseReportsHunkHeaderAnchor(t *testing.T) {
	root := t.TempDir()
	src := "func first() {\n\tprintln(\"same\")\n}\n\nfunc target() {\n\tprintln(\"same\")\n}\n"
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &PatchDiagnoseTool{workspaceTool{Root: root}}
	patch := "*** Begin Patch\n*** Update File: main.go\n@@ func target()\n-\tprintln(\"same\")\n+\tprintln(\"target\")\n*** End Patch"
	body, _ := json.Marshal(map[string]string{"patch": patch})
	out, err := tool.Call(context.Background(), string(body), models.Scope{})
	if err != nil {
		t.Fatalf("diagnose: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	files := got["files"].([]any)
	report := files[0].(map[string]any)
	hunks := report["hunk_reports"].([]any)
	hunk := hunks[0].(map[string]any)
	if hunk["anchor"] != "func target()" || int(hunk["anchor_matches"].(float64)) != 1 {
		t.Fatalf("expected anchor diagnostic, got %#v", hunk)
	}
	if hunk["ok"] != true {
		t.Fatalf("expected anchored duplicate hunk to diagnose as ok: %#v", hunk)
	}
}

func TestPatchDiagnoseSuggestsAnchorsForAmbiguousHunk(t *testing.T) {
	root := t.TempDir()
	src := "func first() {\n\tprintln(\"same\")\n}\n\nfunc target() {\n\tprintln(\"same\")\n}\n"
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &PatchDiagnoseTool{workspaceTool{Root: root}}
	patch := "*** Begin Patch\n*** Update File: main.go\n@@\n-\tprintln(\"same\")\n+\tprintln(\"target\")\n*** End Patch"
	body, _ := json.Marshal(map[string]string{"patch": patch})
	out, err := tool.Call(context.Background(), string(body), models.Scope{})
	if err != nil {
		t.Fatalf("diagnose: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	files := got["files"].([]any)
	report := files[0].(map[string]any)
	hunks := report["hunk_reports"].([]any)
	hunk := hunks[0].(map[string]any)
	if hunk["ok"] == true || int(hunk["exact_matches"].(float64)) != 2 {
		t.Fatalf("expected ambiguous hunk, got %#v", hunk)
	}
	anchors, ok := hunk["candidate_anchors"].([]any)
	if !ok || len(anchors) < 2 {
		t.Fatalf("expected candidate anchors, got %#v", hunk["candidate_anchors"])
	}
	joined := fmt.Sprint(anchors)
	for _, want := range []string{"func first()", "func target()", "@@ func target()"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("candidate anchors missing %q: %#v", want, anchors)
		}
	}
}

func TestApplyPatchAmbiguousHunkErrorIncludesCandidateAnchors(t *testing.T) {
	root := t.TempDir()
	src := "func first() {\n\tprintln(\"same\")\n}\n\nfunc target() {\n\tprintln(\"same\")\n}\n"
	if err := os.WriteFile(filepath.Join(root, "main.go"), []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &ApplyPatchTool{workspaceTool{Root: root}}
	args := `{"patch":"*** Begin Patch\n*** Update File: main.go\n@@\n-\tprintln(\"same\")\n+\tprintln(\"target\")\n*** End Patch"}`
	_, err := tool.Call(context.Background(), args, models.Scope{})
	if err == nil {
		t.Fatal("expected ambiguous hunk error")
	}
	msg := err.Error()
	for _, want := range []string{"candidate anchors", "func first()", "func target()", "@@ func target()"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error missing %q:\n%s", want, msg)
		}
	}
}

func TestPatchDiagnoseWithNewSuggestsPatchAndEdit(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("alpha\nbeta actual\ngamma\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &PatchDiagnoseTool{workspaceTool{Root: root}}
	out, err := tool.Call(context.Background(), `{"path":"a.txt","old":"beta stale","new":"beta fixed"}`, models.Scope{})
	if err != nil {
		t.Fatalf("diagnose: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil {
		t.Fatalf("decode: %v\n%s", err, out)
	}
	if !strings.Contains(fmt.Sprint(got["suggested_patch"]), "*** Update File: a.txt") {
		t.Fatalf("expected suggested patch, got %#v", got["suggested_patch"])
	}
	edit, ok := got["suggested_edit"].(map[string]any)
	if !ok || !strings.Contains(fmt.Sprint(edit["old"]), "beta actual") || edit["new"] != "beta fixed" {
		t.Fatalf("expected suggested edit with candidate old text, got %#v", got["suggested_edit"])
	}
}

func TestApplyPatchExactEditFailureIncludesDiagnostic(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, "a.txt"), []byte("alpha\nbeta actual\ngamma\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tool := &ApplyPatchTool{workspaceTool{Root: root}}
	_, err := tool.Call(context.Background(), `{"path":"a.txt","edits":[{"old":"beta stale","new":"beta fixed"}]}`, models.Scope{})
	if err == nil {
		t.Fatal("expected edit failure")
	}
	msg := err.Error()
	for _, want := range []string{"old text not found", "closest window line", "suggested_old", "suggested_patch"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("error missing %q:\n%s", want, msg)
		}
	}
}
