package server

import (
	"slices"
	"testing"
)

func TestSlimSkillVisibilityDefaultsAndMigration(t *testing.T) {
	s, _, _ := managedTaskFixture(t)

	agentSkills := func(key string) []string {
		t.Helper()
		a, err := s.m.pg.GetAgentByKey(key)
		if err != nil || a == nil {
			t.Fatalf("agent %s unavailable: %v", key, err)
		}
		names, err := s.m.pg.AgentSkillNames(a.ID)
		if err != nil {
			t.Fatalf("AgentSkillNames(%s): %v", key, err)
		}
		return names
	}
	hasSkill := func(key, skill string) bool {
		return slices.Contains(agentSkills(key), skill)
	}

	// Snapshot original visibility for roles mutated in sub-checks so sibling tests
	// sharing the isolated DB always see clean defaults.
	mutatedKeys := []string{"auto", "planner", "mainagent", "worker", "pentest"}
	orig := make(map[string][]string, len(mutatedKeys))
	for _, key := range mutatedKeys {
		orig[key] = agentSkills(key)
	}
	t.Cleanup(func() {
		for _, key := range mutatedKeys {
			if a, _ := s.m.pg.GetAgentByKey(key); a != nil {
				_ = s.m.pg.SetAgentSkillVisibility(a.ID, orig[key])
			}
		}
		_ = s.m.pg.SetBool("skill_visibility_slim_v1", true)
	})

	// 1. Fresh/migrated startup defaults: orchestrator/planners/workers only see
	// high-frequency skills suited to their role.
	if hasSkill("auto", "api-recon") {
		t.Fatalf("auto should not bind api-recon by default, got %v", agentSkills("auto"))
	}
	for _, role := range []string{"planner", "mainagent"} {
		if !hasSkill(role, "research-workflow") || !hasSkill(role, "website-analysis") {
			t.Fatalf("%s missing core research skills: %v", role, agentSkills(role))
		}
		if hasSkill(role, "android-analysis") {
			t.Fatalf("%s should not bind android-analysis by default: %v", role, agentSkills(role))
		}
	}
	for _, role := range []string{"worker", "pentest"} {
		for _, want := range []string{"api-recon", "research-workflow", "website-analysis", "sql-injection", "capture-workflow", "ssrf-observation"} {
			if !hasSkill(role, want) {
				t.Fatalf("%s missing expected default skill %q: %v", role, want, agentSkills(role))
			}
		}
		for _, unwanted := range []string{"component-analysis", "desktop-security", "server-browser-security", "android-analysis"} {
			if hasSkill(role, unwanted) {
				t.Fatalf("%s should not bind niche/specialist skill %q by default: %v", role, unwanted, agentSkills(role))
			}
		}
	}
	if !hasSkill("component_analyst", "component-analysis") || !hasSkill("component_analyst", "research-workflow") {
		t.Fatalf("component_analyst missing specialist skills: %v", agentSkills("component_analyst"))
	}
	if !hasSkill("js_analyst", "js-analysis") || !hasSkill("js_analyst", "website-analysis") {
		t.Fatalf("js_analyst missing specialist skills: %v", agentSkills("js_analyst"))
	}
	if !hasSkill("reporter", "vulnerability-report") {
		t.Fatalf("reporter missing vulnerability-report: %v", agentSkills("reporter"))
	}

	// 2. Existing-DB upgrade path: legacy bindings are cleaned once, then manual
	// user opt-ins survive subsequent restarts/re-seeding.
	if err := s.m.pg.SetBool("skill_visibility_slim_v1", false); err != nil {
		t.Fatal(err)
	}
	autoAgent, _ := s.m.pg.GetAgentByKey("auto")
	plannerAgent, _ := s.m.pg.GetAgentByKey("planner")
	workerAgent, _ := s.m.pg.GetAgentByKey("worker")
	if err := s.m.pg.ToggleSkillVisibility(autoAgent.ID, "api-recon", true); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.ToggleSkillVisibility(plannerAgent.ID, "android-analysis", true); err != nil {
		t.Fatal(err)
	}
	for _, legacy := range []string{"component-analysis", "desktop-security", "server-browser-security", "android-analysis"} {
		if err := s.m.pg.ToggleSkillVisibility(workerAgent.ID, legacy, true); err != nil {
			t.Fatal(err)
		}
	}
	s.seedSlimSkillVisibility()
	if !s.m.pg.GetBool("skill_visibility_slim_v1", false) {
		t.Fatal("skill_visibility_slim_v1 flag was not set after migration")
	}
	if hasSkill("auto", "api-recon") {
		t.Fatalf("legacy auto/api-recon not cleaned: %v", agentSkills("auto"))
	}
	if hasSkill("planner", "android-analysis") {
		t.Fatalf("legacy planner/android-analysis not cleaned: %v", agentSkills("planner"))
	}
	for _, legacy := range []string{"component-analysis", "desktop-security", "server-browser-security", "android-analysis"} {
		if hasSkill("worker", legacy) {
			t.Fatalf("legacy worker/%s not cleaned: %v", legacy, agentSkills("worker"))
		}
	}

	// User manually enables desktop-security on worker via /system/skills.
	if err := s.m.pg.ToggleSkillVisibility(workerAgent.ID, "desktop-security", true); err != nil {
		t.Fatal(err)
	}
	s.seedSlimSkillVisibility()
	if err := ConfigureResearchWorkflow(s.m.pg); err != nil {
		t.Fatal(err)
	}
	if err := SeedAndroidTools(s.m.pg); err != nil {
		t.Fatal(err)
	}
	if !hasSkill("worker", "desktop-security") {
		t.Fatalf("user opt-in worker/desktop-security was overwritten on restart: %v", agentSkills("worker"))
	}

	// 3. Explicit `-configure-android` enables android-analysis on execution roles
	// (worker, pentest) only, without re-adding it to planners.
	if err := ConfigureAndroidTools(s.m.pg); err != nil {
		t.Fatal(err)
	}
	if !hasSkill("worker", "android-analysis") || !hasSkill("pentest", "android-analysis") {
		t.Fatalf("ConfigureAndroidTools did not enable android-analysis on worker/pentest")
	}
	if hasSkill("planner", "android-analysis") || hasSkill("mainagent", "android-analysis") {
		t.Fatalf("ConfigureAndroidTools should not bind android-analysis onto planner/mainagent")
	}
}
