package server

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"lansu/agent"
)

func TestEngagementModeSkillAlwaysCoreAndPresentOnDisk(t *testing.T) {
	visible := append(fullCatalog(), "engagement-mode")
	got := routeSkills(routeInputs{visible: visible, endpointTech: []string{"mysql"}})
	if !hasSkill(got, "engagement-mode") {
		t.Fatalf("engagement-mode core skill must never be routed out, got %v", got)
	}

	raw, err := os.ReadFile(filepath.Join("..", "skills", "engagement-mode", "SKILL.md"))
	if err != nil {
		t.Fatalf("read skills/engagement-mode/SKILL.md: %v", err)
	}
	content := string(raw)
	for _, want := range []string{"name: engagement-mode", `engagement_mode = "breach"`, `engagement_mode = "src"`} {
		if !strings.Contains(content, want) {
			t.Fatalf("skills/engagement-mode/SKILL.md missing %q", want)
		}
	}
}

func TestStartAgentTaskExposesEngagementModeSchema(t *testing.T) {
	s := &Server{}
	var found bool
	for _, tool := range s.managedTaskTools() {
		if tool.Spec().Name != "start_agent_task" {
			continue
		}
		found = true
		props, ok := tool.Spec().Parameters["properties"].(map[string]any)
		if !ok {
			t.Fatal("start_agent_task missing properties map")
		}
		param, ok := props["engagement_mode"].(map[string]any)
		if !ok {
			t.Fatal("start_agent_task missing engagement_mode parameter")
		}
		var got []string
		switch vals := param["enum"].(type) {
		case []string:
			got = vals
		case []any:
			for _, v := range vals {
				if s, ok := v.(string); ok {
					got = append(got, s)
				}
			}
		}
		if !reflect.DeepEqual(got, []string{"breach", "src"}) {
			t.Fatalf("unexpected engagement_mode enum: %#v", param["enum"])
		}
		scopeParam, ok := props["scope_mode"].(map[string]any)
		if !ok {
			t.Fatal("start_agent_task missing scope_mode parameter")
		}
		var scopeGot []string
		switch vals := scopeParam["enum"].(type) {
		case []string:
			scopeGot = vals
		case []any:
			for _, v := range vals {
				if s, ok := v.(string); ok {
					scopeGot = append(scopeGot, s)
				}
			}
		}
		if !reflect.DeepEqual(scopeGot, []string{"autonomous", "explicit"}) {
			t.Fatalf("unexpected scope_mode enum: %#v", scopeParam["enum"])
		}
	}
	if !found {
		t.Fatal("start_agent_task not found in managedTaskTools")
	}
}

func TestBuildBootstrapIntentPayloadSwitchesByScopeMode(t *testing.T) {
	broad := buildBootstrapIntentPayload("Google 全部 SRC 资产漏洞挖掘", "自主收集 Google 全部 SRC 可收资产并挖掘漏洞\n"+agent.ScopeModeTaskDirective(agent.ScopeModeAutonomous))
	if broad["scope_mode"] != agent.ScopeModeAutonomous {
		t.Fatalf("expected autonomous scope_mode on broad SRC bootstrap, got %#v", broad["scope_mode"])
	}
	if sum, _ := broad["summary"].(string); !strings.Contains(sum, "资产面自主收集") {
		t.Fatalf("expected autonomous discovery bootstrap summary, got %q", sum)
	}

	explicit := buildBootstrapIntentPayload("针对 https://aistudio.google.com 越权验证", "仅测试 https://aistudio.google.com\n"+agent.ScopeModeTaskDirective(agent.ScopeModeExplicit))
	if _, hasScopeMode := explicit["scope_mode"]; hasScopeMode {
		t.Fatalf("expected explicit bootstrap not to mark autonomous scope_mode, got %#v", explicit["scope_mode"])
	}
	if sum, _ := explicit["summary"].(string); !strings.Contains(sum, "首探快车道") {
		t.Fatalf("expected explicit fast-track bootstrap summary, got %q", sum)
	}
}

func TestParseAllTargetsExtractsMultipleExplicitDomainsAndSkipsFilenames(t *testing.T) {
	targets := parseAllTargets("重点测试 https://aistudio.google.com/app、notebooklm.google.com 和 gemini.google.com，输出 report.docx，忽略 main.go 与 page.tsx")
	hosts := map[string]bool{}
	for _, tg := range targets {
		hosts[tg.host] = true
	}
	for _, want := range []string{"aistudio.google.com", "notebooklm.google.com", "gemini.google.com"} {
		if !hosts[want] {
			t.Fatalf("expected explicit host %q extracted, got %+v", want, targets)
		}
	}
	for _, bad := range []string{"report.docx", "main.go", "page.tsx"} {
		if hosts[bad] {
			t.Fatalf("filename %q must not be parsed as a host, got %+v", bad, targets)
		}
	}
}
