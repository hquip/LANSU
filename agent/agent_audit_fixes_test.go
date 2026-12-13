package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	nativeModel "xbai/llm"
	nativePolicy "xbai/permission"
	nativeScope "xbai/scope"
	actool "xbai/tool"
)

func TestTaskProbeCacheDuplicateKeyExpiryDoesNotEvictFreshEntry(t *testing.T) {
	c := NewTaskProbeCache(20*time.Millisecond, 2)
	t0 := time.Now()
	c.put("k1", "w1", "old-v1", t0)
	c.put("k2", "w1", "v2", t0)

	// Expire k1 on get, then re-insert k1 with fresh value.
	if _, ok := c.get("k1", t0.Add(50*time.Millisecond)); ok {
		t.Fatal("expected k1 expired")
	}
	t1 := t0.Add(60 * time.Millisecond)
	c.put("k1", "w1", "fresh-v1", t1)
	// Insert k3 to trigger FIFO eviction of the stale k1 slot; fresh k1 MUST survive.
	c.put("k3", "w1", "v3", t1)

	got, ok := c.get("k1", t1.Add(5*time.Millisecond))
	if !ok || got.value != "fresh-v1" {
		t.Fatalf("stale order slot wrongly evicted fresh k1: ok=%v got=%+v", ok, got)
	}
	c.Clear()
	if n, _, _ := c.Stats(); n != 0 {
		t.Fatalf("expected Clear() to empty cache, got %d entries", n)
	}
}

func TestInvestigationRelevantToolExcludesBookkeepingTools(t *testing.T) {
	for _, toolName := range []string{
		"ack_agent_task_feedback",
		"record_reflection",
		"submit_finding_validation",
		"verify_claim_fresh_eye",
		"list_findings",
		"list_assets",
		"node_detail",
		"world_model_summary",
		"publish_capability",
	} {
		if investigationRelevantTool(toolName) {
			t.Errorf("expected bookkeeping/meta tool %q excluded from investigationRelevantTool", toolName)
		}
	}
	if !investigationRelevantTool("Bash") || !investigationRelevantTool("batch_probe") {
		t.Error("expected active probe tools to remain investigation-relevant")
	}
}

func TestAttackSpecialistsHaveCoreDomainToolsAndWrapup(t *testing.T) {
	byAgent := builtinToolsByAgent()
	for _, role := range []string{"auth_logic_tester", "injection_tester", "client_xss_tester"} {
		tools := byAgent[role]
		names := map[string]bool{}
		for _, tl := range tools {
			names[tl.Spec().Name] = true
		}
		for _, want := range []string{"report_finding", "insert_assets", "list_assets", "list_findings", "record_fact"} {
			if !names[want] {
				t.Errorf("specialist %q missing core tool %q", role, want)
			}
		}
		if wrapupDefaults[role] == "" || taskTimeoutWrapupDefaults[role] == "" {
			t.Errorf("specialist %q missing wrapup/timeout defaults", role)
		}
	}
}

type richStubTool struct {
	boundary string
}

func (r *richStubTool) Spec() nativeModel.ToolSpec { return nativeModel.ToolSpec{Name: "rich_stub"} }
func (r *richStubTool) Active() bool               { return true }
func (r *richStubTool) Call(context.Context, string, nativeScope.Scope) (string, error) {
	return "ok", nil
}
func (r *richStubTool) EffectsFor(string) nativePolicy.Effects {
	return nativePolicy.Effects{nativePolicy.EffectRead}
}
func (r *richStubTool) RiskFor(string) nativePolicy.Risk { return nativePolicy.RiskHigh }
func (r *richStubTool) DelegatesTools() bool             { return true }
func (r *richStubTool) StandingInstruction(string, string) (string, string) {
	return "skill-id", "stand-by"
}
func (r *richStubTool) SkillIdentities(string) []string { return []string{"skill-a"} }
func (r *richStubTool) WorkspaceBoundary() string       { return r.boundary }

func TestGuardedToolForwardsOptionalInterfaces(t *testing.T) {
	wrapped := guardPanic(&richStubTool{boundary: "/workspace"})
	if got := actool.ToolRisk(wrapped, "{}", nativePolicy.Effects{nativePolicy.EffectRead}); got != nativePolicy.RiskHigh {
		t.Fatalf("guardedTool lost RiskFor forwarding: got %q, want %q", got, nativePolicy.RiskHigh)
	}
	if d, ok := actool.UnwrapAs[actool.DelegationTool](wrapped); !ok || !d.DelegatesTools() {
		t.Fatal("guardedTool lost DelegatesTools forwarding")
	}
	if s, ok := actool.UnwrapAs[actool.StandingInstructionTool](wrapped); !ok {
		t.Fatal("guardedTool lost StandingInstructionTool via UnwrapAs")
	} else if id, body := s.StandingInstruction("{}", "out"); id != "skill-id" || body != "stand-by" {
		t.Fatalf("unexpected standing instruction: %q / %q", id, body)
	}
	if sk, ok := actool.UnwrapAs[actool.SkillIdentityTool](wrapped); !ok || len(sk.SkillIdentities("{}")) != 1 {
		t.Fatal("guardedTool lost SkillIdentityTool via UnwrapAs")
	}
	if w, ok := actool.UnwrapAs[interface{ WorkspaceBoundary() string }](wrapped); !ok || w.WorkspaceBoundary() != "/workspace" {
		t.Fatal("guardedTool lost WorkspaceBoundary via UnwrapAs")
	}
	// Ordinary tools wrapped in guardPanic must NOT falsely advertise StandingInstructionTool or WorkspaceBoundary.
	plainWrapped := guardPanic(&fakeProbeTool{name: "plain_tool"})
	if _, ok := actool.UnwrapAs[actool.StandingInstructionTool](plainWrapped); ok {
		t.Fatal("ordinary guardedTool must not match StandingInstructionTool")
	}
	if _, ok := actool.UnwrapAs[interface{ WorkspaceBoundary() string }](plainWrapped); ok {
		t.Fatal("ordinary guardedTool must not match WorkspaceBoundary")
	}
}

func TestAutoChatSystemIncludesSandboxEnvironmentContract(t *testing.T) {
	sys := chatSystem("auto", t.TempDir(), t.TempDir())
	if !strings.Contains(sys, "Linux Bash") || !strings.Contains(sys, "PowerShell") {
		t.Fatalf("expected sandbox environment contract in auto prompt, got tail: %q", sys[max(0, len(sys)-300):])
	}
}
