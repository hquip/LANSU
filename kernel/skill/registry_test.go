package skill

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	policy "xbai/permission"
	models "xbai/scope"
)

func TestLoadSearchAndLoadBody(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeSkill(t, filepath.Join(root, "go-debugger", "SKILL.md"), `---
name: Go Debugger
description: Diagnose Go test failures
tags: [go, debug]
version: "1"
---
# Debug
Run the focused test first.
`)
	writeSkill(t, filepath.Join(root, "nested", "lint.md"), "# Lint\nPrefer go vet.\n")
	writeSkill(t, filepath.Join(root, "go-debugger", "references", "extra.md"), "Reference checklist.\n")
	reg, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	all := reg.All()
	if len(all) != 2 {
		t.Fatalf("expected two skills, got %#v", all)
	}
	hits := reg.SearchWithOptions(SearchOptions{Query: "test failures", Tags: []string{"debug"}, Limit: 10})
	if len(hits) != 1 || hits[0].Name != "Go Debugger" {
		t.Fatalf("unexpected search result: %#v", hits)
	}
	body, err := reg.LoadBody("Go Debugger")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "Run the focused test first") || !strings.Contains(body, "Reference checklist") || strings.Contains(body, "description:") {
		t.Fatalf("unexpected body: %q", body)
	}
	body, err = reg.LoadBody(all[1].Relative)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(body, "Prefer go vet") {
		t.Fatalf("relative path lookup failed: %q", body)
	}
}

func TestLoadDuplicateRootsAndAmbiguousNames(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	left := filepath.Join(base, "left")
	right := filepath.Join(base, "right")
	writeSkill(t, filepath.Join(left, "one.md"), "---\nname: Shared\n---\nleft\n")
	writeSkill(t, filepath.Join(right, "one.md"), "---\nname: Shared\n---\nright\n")
	reg, err := Load(left, left, right)
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.All()) != 2 {
		t.Fatalf("duplicate root was not ignored: %#v", reg.All())
	}
	if _, err := reg.LoadBody("Shared"); err == nil || !strings.Contains(err.Error(), "ambiguous") {
		t.Fatalf("expected ambiguous name error, got %v", err)
	}
}

func TestLoadRejectsEscapingSymlink(t *testing.T) {
	if os.Getenv("CI") == "windows" {
		t.Skip("symlink creation may require elevated privileges on Windows")
	}
	t.Parallel()
	base := t.TempDir()
	root := filepath.Join(base, "root")
	outside := filepath.Join(base, "outside.md")
	if err := os.MkdirAll(root, 0o755); err != nil {
		t.Fatal(err)
	}
	writeSkill(t, outside, "secret")
	if err := os.Symlink(outside, filepath.Join(root, "escape.md")); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, err := Load(root); err == nil || !strings.Contains(err.Error(), "outside configured root") {
		t.Fatalf("expected escaping symlink error, got %v", err)
	}
}

func TestSkillTools(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeSkill(t, filepath.Join(root, "skill.md"), "---\nname: Search Me\ntags: [code]\n---\nbody\n")
	reg, err := Load(root)
	if err != nil {
		t.Fatal(err)
	}
	tools := Tools(reg)
	if len(tools) != 2 {
		t.Fatalf("expected two tools, got %d", len(tools))
	}
	if got := tools[0].Spec().Name; got != "list_skills" {
		t.Fatalf("unexpected first tool %q", got)
	}
	if effects, ok := tools[0].(interface{ Effects() policy.Effects }); !ok || !effects.Effects().Contains(policy.EffectRead) {
		t.Fatal("list_skills must declare read effect")
	}
	list, err := tools[0].Call(context.Background(), `{"query":"search"}`, models.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var rows []Skill
	if err := json.Unmarshal([]byte(list), &rows); err != nil || len(rows) != 1 {
		t.Fatalf("list_skills output invalid: %v %s", err, list)
	}
	loaded, err := tools[1].Call(context.Background(), `{"name":"Search Me"}`, models.Scope{})
	if err != nil || !strings.Contains(loaded, "body") {
		t.Fatalf("load_skill failed: %v %q", err, loaded)
	}
}

func TestSkillBodyLimit(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	writeSkill(t, filepath.Join(root, "large.md"), strings.Repeat("x", DefaultMaxBodyBytes+1))
	if _, err := Load(root); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("expected body limit error, got %v", err)
	}
}

func writeSkill(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}
