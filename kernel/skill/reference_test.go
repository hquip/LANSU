package skill

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"unicode/utf8"
	"xbai/scope"
)

func TestReferencesRespectVisibilityAliasesAndUTF8Paging(t *testing.T) {
	root := t.TempDir()
	writeSkill(t, filepath.Join(root, "reader", "SKILL.md"), "---\nname: reader\nreference_aliases:\n  library: ../shared/references\n---\nParent contract.")
	writeSkill(t, filepath.Join(root, "shared", "references", "guide.md"), strings.Repeat("中文abc", 30))
	registry, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	registry = registry.SelectDirectories([]string{"reader"})
	selected, ok := registry.Lookup("reader")
	if !ok {
		t.Fatal("reader missing")
	}
	value, err := registry.loadReference(selected, "library/guide.md", 0, 5)
	if err != nil || !utf8.ValidString(value) || !strings.Contains(value, "next_offset: 3") {
		t.Fatal(value, err)
	}
	for _, path := range []string{"../shared/references/guide.md", "library/../../private.md", "library/.env"} {
		if _, err = registry.loadReference(selected, path, 0, 8); err == nil {
			t.Fatal("reference escaped skill contract", path)
		}
	}
	if _, err = registry.loadReference(selected, "library/guide.md", 1, 8); err == nil {
		t.Fatal("invalid UTF8 offset accepted")
	}
	outside := filepath.Join(t.TempDir(), "outside.md")
	os.WriteFile(outside, []byte("private"), 0600)
	if err = os.Symlink(outside, filepath.Join(root, "shared", "references", "link.md")); err == nil {
		if _, err = registry.loadReference(selected, "library/link.md", 0, 8); err == nil {
			t.Fatal("symlink escaped reference root")
		}
	}
	tool := InvocationTool(registry, nil)
	if _, err = tool.Call(context.Background(), `{"name":"reader","reference":"library/guide.md","limit":8}`, scope.Scope{}); err != nil {
		t.Fatal(err)
	}
	if _, err = tool.Call(context.Background(), `{"name":"shared"}`, scope.Scope{}); err == nil {
		t.Fatal("unbound skill loaded")
	}
}
