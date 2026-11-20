package cliapp

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// --no-skills 行为级验证:doctor 的技能计数在开启/关闭时必须不同,
// 证明技能库加载被标志真实跳过,而不只是参数被接受。
func TestNoSkillsFlagSkipsSkillLibrary(t *testing.T) {
	workspace := t.TempDir()
	// 放一个最小技能:SKILL.md 带 frontmatter 名称。
	skillDir := filepath.Join(workspace, "my-skills", "demo-skill")
	if err := os.MkdirAll(skillDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("---\nname: demo-skill\ndescription: test\n---\nbody\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	configPath := filepath.Join(workspace, "config.yaml")
	config := "llm:\n  enabled: false\nruntime:\n  approval: readonly\n  tool_profile: review\nskills:\n  dirs:\n    - my-skills\n"
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)

	doctorSkills := func(args ...string) float64 {
		t.Helper()
		var out, errOut strings.Builder
		cmd := NewCommand(strings.NewReader(""), &out, &errOut)
		cmd.SetArgs(append([]string{"--cwd", workspace, "--config", configPath, "--json"}, append(args, "doctor")...))
		if err := cmd.Execute(); err != nil {
			t.Fatal(err)
		}
		var doc map[string]any
		if err := json.Unmarshal([]byte(out.String()), &doc); err != nil {
			t.Fatalf("doctor output not json: %q (stderr: %q)", out.String(), errOut.String())
		}
		n, _ := doc["skills"].(float64)
		return n
	}

	if n := doctorSkills(); n < 1 {
		t.Fatalf("baseline: want >=1 skill loaded, got %v", n)
	}
	if n := doctorSkills("--no-skills"); n != 0 {
		t.Fatalf("--no-skills: want 0 skills, got %v", n)
	}
}
