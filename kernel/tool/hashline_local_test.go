package tool

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"xbai/hashline"
	"xbai/scope"
)

func TestLocalToolsReadAndEditHashline(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "sample.go")
	orig := "package sample\n\nfunc calc(x int) int {\n\treturn x * 2\n}\n"
	if err := os.WriteFile(file, []byte(orig), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := WithExecutionContext(context.Background(), &ExecutionContext{WorkingDir: dir})

	readArgs, _ := json.Marshal(map[string]any{"file_path": "sample.go", "hashline": true})
	out, err := NewRead().Call(ctx, string(readArgs), scope.Scope{})
	if err != nil {
		t.Fatalf("Read(hashline=true) failed: %v", err)
	}
	wantAnchor := hashline.Anchor(4, "\treturn x * 2")
	if !strings.Contains(out, wantAnchor+"|\treturn x * 2") {
		t.Fatalf("missing hashline anchor %q in output:\n%s", wantAnchor, out)
	}

	// Single Edit via anchor
	editArgs, _ := json.Marshal(map[string]any{
		"file_path": "sample.go",
		"anchor":    wantAnchor,
		"content":   "\treturn x * 3",
	})
	res, err := NewEdit().Call(ctx, string(editArgs), scope.Scope{})
	if err != nil {
		t.Fatalf("Edit(hashline) failed: %v", err)
	}
	if !strings.Contains(res, "hashline edit") {
		t.Fatalf("unexpected edit response: %q", res)
	}

	// Stale anchor must fail without touching file
	if _, err := NewEdit().Call(ctx, string(editArgs), scope.Scope{}); err == nil || !strings.Contains(err.Error(), "stale anchor") {
		t.Fatalf("expected stale anchor rejection, got: %v", err)
	}

	// MultiEdit via hashline_edits batch
	multiArgs, _ := json.Marshal(map[string]any{
		"file_path": "sample.go",
		"hashline_edits": []map[string]any{
			{"op": "insert_after", "anchor": hashline.Anchor(1, "package sample"), "content": "// hashline batch"},
			{"op": "replace", "anchor": hashline.Anchor(4, "\treturn x * 3"), "content": "\treturn x + 10"},
		},
	})
	if _, err := NewMultiEdit().Call(ctx, string(multiArgs), scope.Scope{}); err != nil {
		t.Fatalf("MultiEdit(hashline) failed: %v", err)
	}
	got, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	want := "package sample\n// hashline batch\n\nfunc calc(x int) int {\n\treturn x + 10\n}\n"
	if string(got) != want {
		t.Fatalf("final content mismatch:\ngot:\n%q\nwant:\n%q", string(got), want)
	}
}

func TestLocalToolsDefaultHashlineAndHostSubprocessGuard(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("hello\nworld\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := WithExecutionContext(context.Background(), &ExecutionContext{
		WorkingDir:             dir,
		DefaultHashline:        true,
		RestrictHostSubprocess: true,
	})
	// DefaultHashline=true emits LINE#HASH|content even when hashline param omitted
	out, err := NewRead().Call(ctx, `{"file_path":"a.txt"}`, scope.Scope{})
	if err != nil {
		t.Fatalf("Read failed: %v", err)
	}
	if !strings.Contains(out, hashline.Anchor(1, "hello")+"|hello") {
		t.Fatalf("expected default hashline output, got:\n%s", out)
	}
	// Explicit hashline=false overrides DefaultHashline
	plain, err := NewRead().Call(ctx, `{"file_path":"a.txt","hashline":false}`, scope.Scope{})
	if err != nil {
		t.Fatalf("Read(hashline=false) failed: %v", err)
	}
	if !strings.Contains(plain, "1\thello") {
		t.Fatalf("expected legacy tab output when hashline=false, got:\n%s", plain)
	}
	// RestrictHostSubprocess blocks host stdio DAP/LSP spawning
	dapStart := DAPTools()[0]
	if _, err := dapStart.Call(ctx, `{"adapter":"dlv"}`, scope.Scope{}); err == nil || !strings.Contains(err.Error(), "RequireShellSandbox") {
		t.Fatalf("expected sandbox guard on host dap_session_start, got: %v", err)
	}
	lspStart := LSPTools()[0]
	if _, err := lspStart.Call(ctx, `{"command":"gopls"}`, scope.Scope{}); err == nil || !strings.Contains(err.Error(), "RequireShellSandbox") {
		t.Fatalf("expected sandbox guard on host lsp_session_start, got: %v", err)
	}
}
