package cliapp

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestExpandChatFileReferencesAttachesExistingWorkspaceFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "src"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "src", "main.go"), []byte("package main\nfunc main() {}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	prompt, paths, err := expandChatFileReferences(root, "请检查 @src/main.go 和 @not-a-file", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(paths) != 1 || paths[0] != "src/main.go" {
		t.Fatalf("paths = %#v", paths)
	}
	for _, want := range []string{"请检查 @src/main.go", "<user-attached-file path=\"src/main.go\">", "package main", "</user-attached-file>"} {
		if !strings.Contains(prompt, want) {
			t.Fatalf("expanded prompt missing %q: %s", want, prompt)
		}
	}
}

func TestExpandChatFileReferencesSupportsQuotedSpacesAndBounds(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "notes with spaces.txt")
	if err := os.WriteFile(path, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	prompt, paths, err := expandChatFileReferences(root, `read @"notes with spaces.txt"`, false)
	if err != nil || len(paths) != 1 || !strings.Contains(prompt, "hello") {
		t.Fatalf("quoted reference prompt=%q paths=%#v err=%v", prompt, paths, err)
	}
}

func TestExpandChatFileReferencesRejectsEscapingAndProtectedFiles(t *testing.T) {
	root := t.TempDir()
	if err := os.WriteFile(filepath.Join(root, ".env"), []byte("API_KEY=secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, _, err := expandChatFileReferences(root, "read @../outside.txt", false); err == nil {
		t.Fatal("escaping @ reference was accepted")
	}
	if _, _, err := expandChatFileReferences(root, "read @.env", true); err == nil || !strings.Contains(err.Error(), "受保护") {
		t.Fatalf("protected @ reference error = %v", err)
	}
	if expanded, paths, err := expandChatFileReferences(root, "read @.env", false); err != nil || len(paths) != 0 || expanded != "read @.env" {
		t.Fatalf("normal session should leave protected @ reference unattached: expanded=%q paths=%#v err=%v", expanded, paths, err)
	}
}
