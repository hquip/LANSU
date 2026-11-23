package server

import (
	"fmt"
	"testing"

	"lansu/agent"
	"lansu/db"
)

func TestSpecialistAgentsAreIndependentTopLevelRoles(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	for _, key := range []string{"js_analyst", "component_analyst"} {
		role, err := s.m.pg.GetAgentByKey(key)
		if err != nil || role == nil {
			t.Fatal("specialist missing from agent registry")
		}
		if !role.Builtin || role.Role != "assistant" || !role.Enabled || !role.Delegatable || role.Executor != "native" {
			t.Fatalf("specialist is not a first-class independent role: key=%s", key)
		}
		prompt, err := s.m.pg.CurrentPrompt(role.ID)
		if err != nil || prompt == "" {
			t.Fatal("specialist has no independent prompt")
		}
		conversation, err := s.m.pg.CreateConversation(key, "Independent specialist fixture", nil)
		if err != nil {
			t.Fatal(err)
		}
		if parent, err := s.m.pg.DelegationForChild(conversation.ID); err != nil || parent != nil {
			t.Fatal("direct specialist conversation was forced into a child delegation")
		}
		skills, err := s.m.pg.AgentSkillNames(role.ID)
		if err != nil || len(skills) == 0 {
			t.Fatal("specialist skill binding missing")
		}
	}
}

func TestSpecialistTaskRolesUseOwnRouterAndOfflineDefaults(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	for _, key := range []string{"js_analyst", "component_analyst"} {
		row, err := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "specialist-" + key, Description: "Owned material analysis", Goal: "Analyze only supplied material and retain source references", Scope: "Already saved material only; no new target requests", ExecutionAgent: key, Acceptance: []string{"Evidence-backed analysis with explicit unknowns"}})
		if err != nil {
			t.Fatal(err)
		}
		task := s.m.ResolveTask(fmt.Sprint(row.TaskID))
		if task == nil {
			t.Fatal("specialist task missing")
		}
		if row.CaptureRequired || row.CaptureBindingID != "" {
			t.Fatal("offline specialist task unexpectedly opened capture or network work")
		}
		if task.WorkerCount != 1 || s.agentsForTask(task).workerRuntime.agentKey != key {
			t.Fatal("specialist was routed through the generic worker model")
		}
	}
}

func TestSpecialistPromptCatalogAndTaskContract(t *testing.T) {
	for _, key := range []string{"js_analyst", "component_analyst"} {
		if agent.BuiltinPromptSeeds()[key] == "" || !db.IsTaskExecutionAgent(key) {
			t.Fatal("specialist is only a skill, not a task execution role")
		}
	}
}

func TestAttackSpecialistAgentsAreDispatchableAndEvolvable(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	for _, key := range []string{"auth_logic_tester", "injection_tester", "client_xss_tester"} {
		role, err := s.m.pg.GetAgentByKey(key)
		if err != nil || role == nil {
			t.Fatalf("attack specialist missing from agent registry: %s", key)
		}
		if !role.Builtin || role.Role != "assistant" || !role.Enabled || !role.Delegatable || role.Executor != "native" {
			t.Fatalf("attack specialist is not a first-class dispatchable role: %s", key)
		}
		prompt, err := s.m.pg.CurrentPrompt(role.ID)
		if err != nil || prompt == "" {
			t.Fatalf("attack specialist has no independent prompt: %s", key)
		}
		skills, err := s.m.pg.AgentSkillNames(role.ID)
		if err != nil || len(skills) == 0 {
			t.Fatalf("attack specialist skill binding missing: %s", key)
		}
		if agent.BuiltinPromptSeeds()[key] == "" || !db.IsTaskExecutionAgent(key) {
			t.Fatalf("attack specialist is not a task execution role: %s", key)
		}
		if !allowedPromptEvolutionTarget(key) {
			t.Fatalf("attack specialist not eligible for layer-3 prompt evolution: %s", key)
		}
		row, err := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "attack-" + key, Description: "Authorized attack validation", Goal: "Validate only in-scope targets with evidence and explicit unknowns", Scope: "Authorized scope only; minimal non-destructive probes", ExecutionAgent: key, Acceptance: []string{"Evidence-backed validation with explicit unknowns"}})
		if err != nil {
			t.Fatalf("attack specialist dispatch failed for %s: %v", key, err)
		}
		task := s.m.ResolveTask(fmt.Sprint(row.TaskID))
		if task == nil || s.agentsForTask(task).workerRuntime.agentKey != key {
			t.Fatalf("attack specialist was routed through the generic worker model: %s", key)
		}
		if !row.CaptureRequired {
			t.Fatalf("attack specialist should default to traffic capture: %s", key)
		}
	}
}
