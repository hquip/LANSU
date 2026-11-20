package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/agent"
	"lansu/db"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"xbai/scope"
)

func TestResearchTaskIsolationVersionsChainsAndServices(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, request := trafficEvidenceServer(t)
	ctx := context.Background()
	finding, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*finding.TaskID)
	feature, err := s.m.pg.SaveResearchItem(ctx, task.ID, "feature", "login", 0, db.ResearchPayload{Title: "登录", State: "open", Purpose: "验证业务身份", NormalFlow: []string{"受控身份登录"}})
	if err != nil {
		t.Fatal(err)
	}
	value := db.ResearchPayload{Title: "权限假设", State: "testing", FeatureID: feature.ID, Hypothesis: "restricted feature", Expected: "normal authorization", FindingID: finding.ID}
	first, err := s.m.pg.SaveResearchItem(ctx, task.ID, "case", "case-a", 0, value)
	if err != nil {
		t.Fatal(err)
	}
	second, err := s.m.pg.SaveResearchItem(ctx, task.ID, "case", "case-b", 0, value)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.SaveResearchItem(ctx, task.ID, "case", "case-a", 0, value); err == nil {
		t.Fatal("duplicate stable key accepted")
	}
	value.State = "blocked"
	if _, err = s.m.pg.SaveResearchItem(ctx, task.ID, "case", "case-a", first.Version, value); err == nil {
		t.Fatal("blocker without resume condition accepted")
	}
	value.Blocker = "missing object"
	value.ResumeCondition = "controlled object available"
	if _, err = s.m.pg.SaveResearchItem(ctx, task.ID, "case", "case-a", first.Version, value); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.SaveResearchItem(ctx, task.ID, "case", "case-a", first.Version, value); err == nil {
		t.Fatal("stale overwrite accepted")
	}
	other, err := s.m.pg.CreateTask("other research", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.m.pg.DeleteTask(other.ID)
	if _, err = s.m.pg.ResearchItem(ctx, other.ID, feature.ID); err == nil {
		t.Fatal("foreign item read")
	}
	if _, err = s.m.pg.SaveResearchItem(ctx, other.ID, "case", "foreign", 0, value); err == nil {
		t.Fatal("foreign feature reference accepted")
	}
	chain, err := s.m.pg.SaveResearchItem(ctx, task.ID, "chain", "chain-a", 0, db.ResearchPayload{Title: "消费关系", State: "hypothetical", Steps: []db.ResearchStep{{CaseID: first.ID, Provides: "candidate input", Consumer: "feature B"}, {CaseID: second.ID, Provides: "candidate output", Consumer: "feature C"}}})
	if err != nil {
		t.Fatal(err)
	}
	if chain.VerifiedSteps != 0 {
		t.Fatal("candidate steps counted as verified")
	}
	chain.Payload.State = "proven"
	if _, err = s.m.pg.SaveResearchItem(ctx, task.ID, "chain", "chain-a", chain.Version, chain.Payload); err == nil {
		t.Fatal("chain promoted itself")
	}
	plan := db.ResearchPayload{Title: "本地变更", State: "planned", Action: "fixture", Destination: "local", SideEffect: "none", RollbackPlan: "remove fixture"}
	change, err := s.m.pg.SaveResearchItem(ctx, task.ID, "service_change", "service-a", 0, plan)
	if err != nil {
		t.Fatal(err)
	}
	plan.State = "closed"
	if _, err = s.m.pg.SaveResearchItem(ctx, task.ID, "service_change", "service-a", change.Version, plan); err == nil {
		t.Fatal("cleanup closed without evidence")
	}
	callCtx := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: task.ID})
	for _, definition := range s.researchTools() {
		if definition.Spec().Name == "research_get_item" {
			if _, err = definition.Call(callCtx, fmt.Sprintf("{\"id\":%d}", first.ID), scope.Scope{}); err != nil {
				t.Fatal(err)
			}
			if _, err = definition.Call(context.Background(), fmt.Sprintf("{\"id\":%d}", first.ID), scope.Scope{}); err == nil {
				t.Fatal("context-free read accepted")
			}
		}
	}
	response := request("GET", fmt.Sprintf("/api/tasks/%d/research?limit=2", task.ID), "")
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	var page struct {
		Items []db.ResearchItem
		Total int
	}
	json.Unmarshal(response.Body.Bytes(), &page)
	if len(page.Items) != 2 || page.Total < 4 {
		t.Fatal("pagination lost records")
	}
}
func TestAPITestScopedPolicyAndNativeJournal(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	finding, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*finding.TaskID)
	schema := json.RawMessage(`{"type":"object"}`)
	if err := s.m.pg.SeedTool("mcp__apitest__httpRaw", "fixture", schema, json.RawMessage(`["worker"]`)); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SeedTool("mcp__apitest__queryPostgres", "fixture", schema, json.RawMessage("[]")); err != nil {
		t.Fatal(err)
	}
	env, _ := json.Marshal(map[string]string{"LANSU_APITEST_MANAGED": "1", "LANSU_APITEST_DATA_DIR": s.m.dir, "LANSU_APITEST_HOST_EXECUTION": "disabled"})
	row := &db.MCPServer{Name: "apitest", Env: env}
	prepared, err := prepareAPITestContext(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: task.ID}), s.m.pg, row, "worker")
	if err != nil {
		t.Fatal(err)
	}
	settings := jsonStrMap(prepared.Env)
	if settings["LANSU_APITEST_TASK_ROOT"] != filepath.Join(s.m.dir, "tasks", fmt.Sprint(task.ID)) || settings["LANSU_APITEST_HOST_EXECUTION"] != "disabled" {
		t.Fatal("scope or explicit host policy lost")
	}
	if !apiTestToolVisible(prepared, "mcp__apitest__httpRaw") || apiTestToolVisible(prepared, "mcp__apitest__queryPostgres") {
		t.Fatal("agent allowlist lost")
	}
	change := map[string]any{"change_id": "journal-a", "service": "local fixture", "account": "fixture identity", "resource": "owned", "action": "simulated activation", "before_state": "absent", "billing": map[string]any{"mode": "free"}, "cleanup": map[string]any{"steps": []any{"remove local fixture"}, "verification": "check local terminal state"}}
	planned, err := ApplyNativeServiceRecord(ctx, s.m.pg, task.ID, "record", "", change, nil)
	if err != nil {
		t.Fatal(err)
	}
	submitted, err := ApplyNativeServiceRecord(ctx, s.m.pg, task.ID, "begin", planned.Key, nil, nil)
	if err != nil || submitted.Payload.State != "unknown" {
		t.Fatal("intent was not recorded before dispatch", err)
	}
	if _, err = ApplyNativeServiceRecord(ctx, s.m.pg, task.ID, "begin", planned.Key, nil, nil); err == nil {
		t.Fatal("unknown service operation replayed")
	}
	if _, err = ApplyNativeServiceRecord(ctx, s.m.pg, task.ID, "update", planned.Key, nil, map[string]any{"operation_status": "closed", "observed": "not checked"}); err == nil {
		t.Fatal("terminal service state lacked execution evidence")
	}
	if _, err = ApplyNativeServiceRecord(ctx, s.m.pg, task.ID, "update", planned.Key, nil, map[string]any{"account": "another identity"}); err == nil {
		t.Fatal("immutable service identity changed")
	}
	if err = ConfigureResearchWorkflow(s.m.pg); err != nil {
		t.Fatal(err)
	}
	names, _ := s.m.pg.AgentSkillNames(func() int64 { role, _ := s.m.pg.GetAgentByKey("worker"); return role.ID }())
	if !strings.Contains(strings.Join(names, ","), "research-workflow") {
		t.Fatal("workflow skill not bound")
	}
}
