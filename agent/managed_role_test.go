package agent

import (
	"strings"
	"testing"
)

func TestManagedPentestExecutionRoleKeepsTaskContract(t *testing.T) {
	old := PromptOverride
	PromptOverride = nil
	t.Cleanup(func() { PromptOverride = old })
	managed := workerSystemForRole("pentest", "http://127.0.0.1:1", "synthetic-ca", "synthetic-data", "synthetic-work")
	if !strings.Contains(managed, "独立渗透") || !strings.Contains(managed, "受管任务执行模式") || !strings.Contains(managed, "独立验收") {
		t.Fatal("managed solo execution lost its role or review contract")
	}
	ordinary := workerSystem("", "", "synthetic-data", "synthetic-work")
	if strings.Contains(ordinary, "受管任务执行模式") {
		t.Fatal("ordinary worker behavior was changed into solo mode")
	}
}

func TestTopLevelSpecialistsKeepOwnPromptWithoutStoredOverride(t *testing.T) {
	old := PromptOverride
	PromptOverride = nil
	t.Cleanup(func() { PromptOverride = old })
	for key, expected := range map[string]string{"js_analyst": "JS 分析", "component_analyst": "组件分析"} {
		if prompt := chatSystem(key, "synthetic-data", "synthetic-work"); !strings.Contains(prompt, expected) || !strings.Contains(prompt, "顶级 Agent") {
			t.Fatal("standalone specialist fell back to the generic assistant")
		}
		if prompt := workerSystemForRole(key, "", "", "synthetic-data", "synthetic-work"); !strings.Contains(prompt, expected) || !strings.Contains(prompt, "受管分析任务执行模式") {
			t.Fatal("managed specialist lost its role or task contract")
		}
	}
}
