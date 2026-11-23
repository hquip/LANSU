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

func TestShippedAPIReconSkillSlimEntryAndReferences(t *testing.T) {
	skillsRoot := filepath.Join("..", "..", "skills")
	registry, err := Load(skillsRoot)
	if err != nil {
		t.Fatalf("load shipped skills: %v", err)
	}
	registry = registry.SelectDirectories([]string{"api-recon"})
	entry, ok := registry.Lookup("api-recon")
	if !ok {
		t.Fatal("api-recon skill missing")
	}
	body, err := registry.LoadBody(entry.ID)
	if err != nil {
		t.Fatalf("load api-recon body: %v", err)
	}
	if len(body) > 6144 {
		t.Fatalf("api-recon SKILL.md body too large (%d bytes > 6144); keep heavy phase playbooks in references/", len(body))
	}
	for _, ref := range []string{
		"references/phases/static-and-params.md",
		"references/phases/runtime-and-report.md",
		"reference.md",
	} {
		if !strings.Contains(body, ref) {
			t.Fatalf("api-recon SKILL.md should index %s", ref)
		}
	}
	tool := InvocationTool(registry, nil)
	mainOut, err := tool.Call(context.Background(), `{"name":"api-recon"}`, scope.Scope{})
	if err != nil {
		t.Fatalf("load api-recon SKILL.md: %v", err)
	}
	if !strings.Contains(mainOut, "api-recon") {
		t.Fatalf("unexpected api-recon main output: %q", mainOut)
	}
	for _, tc := range []struct {
		ref     string
		snippet string
	}{
		{"references/phases/static-and-params.md", "Phase 1b"},
		{"references/phases/runtime-and-report.md", "Phase 3"},
		{"reference.md", "harvest_static.py"},
	} {
		refText, err := registry.loadReference(entry, tc.ref, 0, 16384)
		if err != nil {
			t.Fatalf("loadReference api-recon %s: %v", tc.ref, err)
		}
		if !strings.Contains(refText, tc.snippet) {
			t.Fatalf("reference %s missing expected content %q", tc.ref, tc.snippet)
		}
		if _, err := tool.Call(context.Background(), `{"name":"api-recon","reference":"`+tc.ref+`","limit":16384}`, scope.Scope{}); err != nil {
			t.Fatalf("tool.Call api-recon reference %s: %v", tc.ref, err)
		}
	}
}
