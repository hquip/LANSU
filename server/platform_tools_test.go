package server

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	nativeTool "xbai/tool"
)

// TestSkillTools functionally exercises create_skill + update_skill_file against a
// temp skill dir (no DB needed — these tools only touch the filesystem).
func TestSkillTools(t *testing.T) {
	dir := t.TempDir()
	s := &Server{skillDir: dir}

	// create_skill writes a spec-compliant SKILL.md.
	in, _ := json.Marshal(map[string]any{
		"name": "my-skill", "description": "does X", "instructions": "## do\n1. a",
	})
	res, err := nativeTool.CallResult(context.Background(), s.toolCreateSkill(), in, nil)
	if err != nil || res.IsError {
		t.Fatalf("create_skill: err=%v result=%+v", err, res)
	}
	md, err := os.ReadFile(filepath.Join(dir, "my-skill", "SKILL.md"))
	if err != nil {
		t.Fatalf("SKILL.md not written: %v", err)
	}
	if !strings.Contains(string(md), "name: my-skill") || !strings.Contains(string(md), "description: does X") || !strings.Contains(string(md), "1. a") {
		t.Fatalf("SKILL.md content:\n%s", md)
	}

	// creating the same skill again fails.
	if r, _ := nativeTool.CallResult(context.Background(), s.toolCreateSkill(), in, nil); !r.IsError {
		t.Fatal("duplicate create should error")
	}

	// invalid name rejected.
	bad, _ := json.Marshal(map[string]any{"name": "Bad Name", "description": "x"})
	if r, _ := nativeTool.CallResult(context.Background(), s.toolCreateSkill(), bad, nil); !r.IsError {
		t.Fatal("invalid skill name should error")
	}

	// update_skill_file writes a nested script; path traversal is rejected.
	up, _ := json.Marshal(map[string]any{"name": "my-skill", "file": "scripts/run.py", "content": "print(1)"})
	if r, err := nativeTool.CallResult(context.Background(), s.toolUpdateSkillFile(), up, nil); err != nil || r.IsError {
		t.Fatalf("update_skill_file: err=%v result=%+v", err, r)
	}
	got, err := os.ReadFile(filepath.Join(dir, "my-skill", "scripts", "run.py"))
	if err != nil || string(got) != "print(1)" {
		t.Fatalf("nested file not written: %v %q", err, got)
	}
	evil, _ := json.Marshal(map[string]any{"name": "my-skill", "file": "../escape.txt", "content": "x"})
	if r, _ := nativeTool.CallResult(context.Background(), s.toolUpdateSkillFile(), evil, nil); !r.IsError {
		t.Fatal("path traversal should be rejected")
	}

	// create_skill with empty instructions scaffolds the four-part principle template.
	scaffoldIn, _ := json.Marshal(map[string]any{"name": "template-skill", "description": "four-part check"})
	if r, err := nativeTool.CallResult(context.Background(), s.toolCreateSkill(), scaffoldIn, nil); err != nil || r.IsError {
		t.Fatalf("create_skill scaffold: err=%v result=%+v", err, r)
	}
	scaffoldMD, err := os.ReadFile(filepath.Join(dir, "template-skill", "SKILL.md"))
	if err != nil {
		t.Fatalf("read scaffold SKILL.md: %v", err)
	}
	for _, want := range []string{
		"前置指纹 / 触发特征",
		"底层机理 / 缺陷根因",
		"基础验证构造与对照",
		"常见拦截点与等价变形",
		"授权范围与证据边界",
	} {
		if !strings.Contains(string(scaffoldMD), want) {
			t.Fatalf("scaffold SKILL.md missing %q:\n%s", want, scaffoldMD)
		}
	}
}
