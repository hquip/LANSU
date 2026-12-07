package agentcore

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xbai/hashline"
	models "xbai/scope"
)

func TestWorkspaceReadAndApplyPatchHashline(t *testing.T) {
	root := t.TempDir()
	target := filepath.Join(root, "app.go")
	orig := "package app\n\nfunc vulnerable(q string) string {\n\treturn \"SELECT * FROM users WHERE name='\" + q + \"'\"\n}\n"
	if err := os.WriteFile(target, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}

	readTool := &ReadFileTool{workspaceTool{Root: root}}
	readArgs, _ := json.Marshal(map[string]any{"path": "app.go", "hashline": true})
	annotated, err := readTool.Call(context.Background(), string(readArgs), models.Scope{})
	if err != nil {
		t.Fatalf("workspace_read_file(hashline=true): %v", err)
	}
	line4Anchor := hashline.Anchor(4, "\treturn \"SELECT * FROM users WHERE name='\" + q + \"'\"")
	if !strings.Contains(annotated, line4Anchor+"|") {
		t.Fatalf("expected anchor %q in:\n%s", line4Anchor, annotated)
	}

	patchTool := &ApplyPatchTool{workspaceTool{Root: root}}
	// Dry-run first
	dryArgs, _ := json.Marshal(map[string]any{
		"path":               "app.go",
		"dry_run":            true,
		"expected_file_hash": hashline.FileHash(orig),
		"hashline_edits": []map[string]any{
			{"op": "replace", "anchor": line4Anchor, "content": "\treturn parameterizedQuery(q)"},
		},
	})
	dryOut, err := patchTool.Call(context.Background(), string(dryArgs), models.Scope{})
	if err != nil {
		t.Fatalf("dry_run hashline patch failed: %v", err)
	}
	if !strings.Contains(dryOut, `"mode": "hashline"`) || !strings.Contains(dryOut, `"would_change": true`) {
		t.Fatalf("unexpected dry_run output: %s", dryOut)
	}

	// Real write with backup
	applyArgs, _ := json.Marshal(map[string]any{
		"path":               "app.go",
		"expected_file_hash": hashline.FileHash(orig),
		"hashline_edits": []map[string]any{
			{"op": "replace", "anchor": line4Anchor, "content": "\treturn parameterizedQuery(q)"},
		},
	})
	out, err := patchTool.Call(context.Background(), string(applyArgs), models.Scope{})
	if err != nil {
		t.Fatalf("apply hashline patch failed: %v", err)
	}
	if !strings.Contains(out, "hashline edit(s)") || !strings.Contains(out, "backup=") {
		t.Fatalf("unexpected apply output: %q", out)
	}
	got, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "parameterizedQuery(q)") {
		t.Fatalf("patch not applied:\n%s", string(got))
	}

	// Reusing stale anchor must fail cleanly
	if _, err := patchTool.Call(context.Background(), string(applyArgs), models.Scope{}); err == nil {
		t.Fatal("expected stale hashline / file hash error on second apply")
	}
}
