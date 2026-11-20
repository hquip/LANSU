package embedded

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRunRejectsEmptyTaskWithoutStartingEngine(t *testing.T) {
	var out, errOut bytes.Buffer
	err := Run(context.Background(), Params{}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "task is required") {
		t.Fatalf("Run() error = %v, want task validation error", err)
	}
	if out.Len() != 0 || errOut.Len() != 0 {
		t.Fatalf("invalid call wrote output: stdout=%q stderr=%q", out.String(), errOut.String())
	}
}

func TestRunWithDisabledLLMUsesEmbeddedCommandPath(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	for _, entry := range os.Environ() {
		parts := strings.SplitN(entry, "=", 2)
		if strings.HasPrefix(parts[0], "AGENT_") {
			t.Setenv(parts[0], "")
		}
	}
	workspace := t.TempDir()
	configPath := filepath.Join(workspace, "config.yaml")
	config := "llm:\n  enabled: false\nruntime:\n  approval: readonly\n  tool_profile: review\n  self_review: false\n"
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	err := Run(context.Background(), Params{
		Task:      "embedded smoke",
		Workspace: workspace,
		Config:    configPath,
		Profile:   "review",
		Approval:  "readonly",
	}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "LLM is disabled") {
		t.Fatalf("Run() error = %v, want disabled LLM error; stdout=%q stderr=%q", err, out.String(), errOut.String())
	}
	// The CLI intentionally returns before its JSON result envelope when the
	// provider is disabled; reaching this branch still proves the embedded
	// command tree loaded the workspace/config and ran the real validation path.
}

// 连续作业/技能开关:--max-steps 与 --no-skills 必须被真实命令树接受,
// 未知标志会在解析阶段直接报 "unknown flag"。
func TestRunAcceptsMaxStepsAndNoSkillsFlags(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	workspace := t.TempDir()
	configPath := filepath.Join(workspace, "config.yaml")
	config := "llm:\n  enabled: false\nruntime:\n  approval: readonly\n  tool_profile: review\n  self_review: false\n"
	if err := os.WriteFile(configPath, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	err := Run(context.Background(), Params{
		Task:                  "flag acceptance",
		Workspace:             workspace,
		Config:                configPath,
		Profile:               "review",
		Approval:              "readonly",
		MaxSteps:              30,
		NoSkills:              true,
		RequestTimeoutSeconds: 7,
	}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "LLM is disabled") {
		t.Fatalf("Run() error = %v, want disabled LLM error (flags must parse); stdout=%q stderr=%q", err, out.String(), errOut.String())
	}
}
