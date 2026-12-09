package prompttpl

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPromptTemplateExpansionPositionalSliceNamedAndNonRecursive(t *testing.T) {
	dir := t.TempDir()
	tplContent := `---
name: audit
description: Security audit template
args: target, focus=authz
---
Audit target: $1
Focus: {{focus}} / ${severity:-high}
Rest: ${@:2}
Slice: ${@:2:2}
All: $ARGUMENTS
LiteralDollar: $$1
`
	if err := os.WriteFile(filepath.Join(dir, "audit.md"), []byte(tplContent), 0o600); err != nil {
		t.Fatal(err)
	}

	reg := NewRegistry()
	if err := reg.LoadDir(dir, "user"); err != nil {
		t.Fatalf("LoadDir: %v", err)
	}

	reserved := map[string]struct{}{"help": {}, "model": {}}
	tpl, out, matched, err := reg.Expand(`/audit "api/auth.go" idor ssrf rce --severity=critical`, reserved)
	if err != nil || !matched || tpl == nil {
		t.Fatalf("Expand failed: matched=%v err=%v", matched, err)
	}
	want := "Audit target: api/auth.go\nFocus: idor / critical\nRest: idor ssrf rce\nSlice: idor ssrf\nAll: api/auth.go idor ssrf rce\nLiteralDollar: $1"
	if out != want {
		t.Fatalf("unexpected expansion:\ngot:\n%s\nwant:\n%s", out, want)
	}

	// Non-recursive check: user argument containing "$2" or "{{focus}}" must NOT expand again
	_, out2, matched2, err2 := reg.Expand(`/audit '$2 {{focus}}' second-arg`, reserved)
	if err2 != nil || !matched2 {
		t.Fatalf("non-recursive expand failed: %v", err2)
	}
	want2 := "Audit target: $2 {{focus}}\nFocus: second-arg / high\nRest: second-arg\nSlice: second-arg\nAll: $2 {{focus}} second-arg\nLiteralDollar: $1"
	if out2 != want2 {
		t.Fatalf("secondary expansion occurred!\ngot:\n%s\nwant:\n%s", out2, want2)
	}
}

func TestPromptTemplateNeverShadowsReservedBuiltins(t *testing.T) {
	reg := NewRegistry()
	if err := reg.Register(Template{Name: "help", Body: "hijacked $1"}); err != nil {
		t.Fatal(err)
	}
	reserved := map[string]struct{}{"help": {}}
	_, _, matched, err := reg.Expand("/help foo", reserved)
	if err != nil || matched {
		t.Fatalf("template must not shadow reserved builtin: matched=%v err=%v", matched, err)
	}
}
