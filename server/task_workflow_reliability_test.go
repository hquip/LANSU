package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lansu/db"
)

func TestTaskWorkflowReadCoverageCannotSkipBodyOrShareReceipts(t *testing.T) {
	s, _, row, _, ctx, _ := workflowFixture(t)
	step, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "coverage", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.FinishTaskStep(ctx, step.ID, "completed", map[string]any{"summary": strings.Repeat("真实证据ABC", 3000)}); err != nil {
		t.Fatal(err)
	}
	step, _ = s.m.pg.TaskStep(ctx, step.ID)
	total := len(step.Result)
	read := func(executor bool, offset, length int) (bool, int) {
		t.Helper()
		result, err := s.taskStepResponse(ctx, step, true, executor, offset, length)
		if err != nil || result.IsError {
			t.Fatalf("read: %v %s", err, result.Output)
		}
		var page struct {
			Complete bool `json:"complete"`
			Next     int  `json:"next_offset"`
		}
		if err = json.Unmarshal([]byte(result.Output), &page); err != nil {
			t.Fatal(err)
		}
		return page.Complete, page.Next
	}
	if complete, next := read(false, total, 4); complete || next != 0 {
		t.Fatal("empty tail acknowledged missing body")
	}
	// The last 4 ASCII JSON bytes are valid rune boundaries, but are not the body.
	if complete, next := read(false, total-2, 4); complete || next != 0 {
		t.Fatal("tail acknowledged missing body")
	}
	if complete, _ := read(false, 0, 1024); complete {
		t.Fatal("prefix acknowledged whole body")
	}
	if complete, _ := read(false, 0, 1024); complete {
		t.Fatal("repeated prefix acknowledged whole body")
	}
	// A complete executor read does not release the Auto guard.
	next := 0
	for {
		complete, n := read(true, next, 8192)
		next = n
		if complete {
			break
		}
	}
	stored, _ := s.m.pg.TaskStep(ctx, step.ID)
	if stored.AutoCollected || !stored.ExecutorCollected {
		t.Fatal("consumer receipts leaked")
	}
	_, frame, _ := s.delegationCaller(ctx)
	if pending, err := s.workflowStopCheck(frame); err != nil || len(pending) == 0 {
		t.Fatal("unread Auto body released stop guard", err)
	}
	// Persisted ranges let a newly fetched snapshot continue after an interruption.
	step, _ = s.m.pg.TaskStep(ctx, step.ID)
	next = 0
	for {
		complete, n := read(false, next, 8192)
		next = n
		if complete {
			break
		}
	}
	stored, _ = s.m.pg.TaskStep(ctx, step.ID)
	if !stored.AutoCollected || !stored.ExecutorCollected {
		t.Fatal("full coverage did not release both consumers")
	}
	if pending, err := s.workflowStopCheck(frame); err != nil || len(pending) != 0 {
		t.Fatal("covered result still blocks", err)
	}
}

func TestTaskWorkflowReadyWorkBypassesDependencyPrefix(t *testing.T) {
	s, _, owner, _, ctx, _ := workflowFixture(t)
	newTask := func(index int) *db.AgentTaskRun {
		task, err := s.m.CreateTaskWithOptions(fmt.Sprintf("Queue fixture %d", index), "Only synthetic dependency selection", db.TaskCreateOptions{WorkerCount: 1, AgentTask: &db.AgentTaskInput{ConversationID: owner.ConversationID, RootRunID: owner.RootRunID, RequestKey: fmt.Sprintf("ready-queue-%d", index), ExecutionAgent: "pentest", Acceptance: []string{"Independent work considered"}, WorkflowEnabled: true}})
		if err != nil {
			t.Fatal(err)
		}
		var id int64
		fmt.Sscan(task.ID, &id)
		row, err := s.m.pg.AgentTaskRun(id)
		if err != nil {
			t.Fatal(err)
		}
		return row
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`UPDATE agent_task_steps SET state='cancelled' WHERE controller_conversation_id=$1 AND state IN('queued','running')`, owner.ConversationID)
	})
	for i := 0; i < 3; i++ {
		row := newTask(i)
		anchor, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "running-anchor", "assets"))
		if err != nil {
			t.Fatal(err)
		}
		_, _ = s.m.pg.Exec(`UPDATE agent_task_steps SET state='running' WHERE id=$1`, anchor.ID)
		for j := 0; j < 15; j++ {
			if _, _, err = s.m.pg.CreateTaskStep(ctx, stepInput(row, fmt.Sprintf("dependent-%d", j), "assets", anchor.ID)); err != nil {
				t.Fatal(err)
			}
		}
	}
	row := newTask(3)
	ready, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "independent", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	s.pumpTaskSteps(ctx)
	stored, _ := s.m.pg.TaskStep(ctx, ready.ID)
	if stored.State == "queued" {
		t.Fatal("independent work starved behind 45 dependency waiters")
	}
	_ = awaitWorkflowStep(t, s, ready.ID)
}

func TestTaskWorkflowStaleReportOffersCurrentVersionAndBlocksOldRun(t *testing.T) {
	s, _, row, task, ctx, record := workflowFixture(t)
	_, err := s.m.pg.Exec(`UPDATE findings SET verification_state='confirmed',verification_version=2,report='old report',evidence_version=2,report_evidence_version=1 WHERE id=$1`, record.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	input := stepInput(row, "old-report", "report")
	input.ResourceID = record.FindingID
	input.InputEvidenceVersion = 1
	input.InputVerificationVersion = 1
	old, _, err := s.m.pg.CreateTaskStep(ctx, input)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.m.pg.FinishTaskStep(ctx, old.ID, "completed", map[string]any{"evidence_version": 1})
	view, err := s.taskWorkflowView(ctx, row, task)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, action := range view["next_actions"].([]map[string]any) {
		if action["kind"] == "report" && action["finding_id"] == record.FindingID {
			found = true
		}
	}
	if !found {
		t.Fatal("old report suppressed updated report action")
	}
	if _, err = s.runReportTaskStep(ctx, old, row, task); err == nil {
		t.Fatal("old report input version accepted")
	}
}

func TestTaskWorkflowControlsPreserveOriginalAndRemapRetriedDependency(t *testing.T) {
	s, _, row, task, ctx, _ := workflowFixture(t)
	first, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "failed-parent", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.m.pg.FinishTaskStep(ctx, first.ID, "failed", map[string]any{"reason": "Owned fixture blocked"})
	dependent, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "failed-child", "assets", first.ID))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.m.pg.FinishTaskStep(ctx, dependent.ID, "blocked", map[string]any{"reason": "Prerequisite failed"})
	if _, err = s.controlTaskStep(ctx, row.TaskID, dependent.ID, "retry", "before-parent"); err == nil {
		t.Fatal("failed prerequisite ignored")
	}
	parentRetry := stepInput(row, "parent-fixed", "assets")
	parentRetry.RetryOf = &first.ID
	good, _, err := s.m.pg.CreateTaskStep(ctx, parentRetry)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.m.pg.FinishTaskStep(ctx, good.ID, "completed", map[string]any{"summary": "Owned fixture delivered"})
	// Hold queue dispatch while checking persisted creation/ownership.
	s.workflowMu.Lock()
	// controlTaskStep does not acquire workflowMu for retries.
	retry, err := s.controlTaskStep(ctx, row.TaskID, dependent.ID, "retry", "child-round-2")
	if err != nil {
		s.workflowMu.Unlock()
		t.Fatal(err)
	}
	if retry.RetryOf == nil || *retry.RetryOf != dependent.ID || len(retry.DependsOn) != 1 || retry.DependsOn[0] != good.ID {
		s.workflowMu.Unlock()
		t.Fatal("retry lost provenance or completed prerequisite")
	}
	if _, err = s.controlTaskStep(ctx, row.TaskID, dependent.ID, "retry", "duplicate-active"); err == nil {
		s.workflowMu.Unlock()
		t.Fatal("concurrent duplicate retry accepted")
	}
	s.workflowMu.Unlock()
	if _, err = s.controlTaskStep(ctx, row.TaskID, retry.ID, "cancel", ""); err != nil {
		t.Fatal(err)
	}
	original, _ := s.m.pg.TaskStep(ctx, dependent.ID)
	if original.State != "blocked" {
		t.Fatal("retry overwrote historical failure")
	}
	state := task.lifecycleSnapshot()
	if state.Status != "running" {
		t.Fatal("step control resumed or stopped original task")
	}
	if _, err = s.controlTaskStep(ctx, row.TaskID+999, retry.ID, "cancel", ""); err == nil {
		t.Fatal("cross-task control accepted")
	}
	view, err := s.taskWorkflowView(ctx, row, task)
	if err != nil {
		t.Fatal(err)
	}
	items := view["steps"].([]map[string]any)
	if items[1]["reason"] != "Prerequisite failed" || items[1]["timing"] == nil {
		t.Fatal("reason/timing omitted")
	}
	if _, err = s.m.pg.Exec(`UPDATE agent_task_runs SET workflow_enabled=false WHERE task_id=$1`, row.TaskID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.controlTaskStep(ctx, row.TaskID, retry.ID, "retry", "legacy"); err == nil {
		t.Fatal("legacy permissions expanded")
	}
}

func TestTaskWorkflowPreflightDistinguishesConfigurationAndRecentProbe(t *testing.T) {
	s, _, _, _, _, _ := workflowFixture(t)
	s.skillDir = t.TempDir()
	// Earlier cases may leave a synthetic active profile or role binding. Make
	// the unconfigured precondition explicit and restore the shared test state.
	active, err := s.m.pg.ActiveProfile()
	if err != nil {
		t.Fatal(err)
	}
	if active != nil {
		t.Cleanup(func() { _ = s.m.pg.SetActiveProfile(active.ID) })
	}
	if _, err := s.m.pg.Exec("UPDATE llm_profiles SET is_default=false WHERE is_default"); err != nil {
		t.Fatal(err)
	}
	for role := range workflowRoleTools {
		actor, err := s.m.pg.GetAgentByKey(role)
		if err != nil {
			t.Fatalf("missing fixture role %s: %v", role, err)
		}
		if actor == nil {
			continue
		}
		t.Cleanup(func() { _ = s.m.pg.SetAgentLLMProfile(role, actor.LLMProfileID) })
		if err := s.m.pg.SetAgentLLMProfile(role, nil); err != nil {
			t.Fatal(err)
		}
	}
	capabilities := s.taskWorkflowCapabilities()
	for _, cap := range capabilities {
		if cap["model_configured"].(bool) || cap["configuration_ready"].(bool) {
			t.Fatal("unconfigured model reported ready")
		}
		if cap["runtime_probe"].(workflowProbe).State != "unverified" {
			t.Fatal("configuration inspection reported a live runtime probe")
		}
		if cap["agent_key"] == "js_analyst" && len(cap["missing_skills"].([]string)) == 0 {
			t.Fatal("missing analysis skill hidden")
		}
	}
	probe := workflowProbe{State: "ready", CheckedAt: time.Now().Add(-11 * time.Minute), DurationMS: 5}
	body, _ := json.Marshal(probe)
	_ = s.m.pg.SetSetting("workflow.probe.test", string(body))
	if s.cachedWorkflowProbe("workflow.probe.test").State != "unverified" {
		t.Fatal("expired probe treated as healthy")
	}
	if workflowProbeKey("model", map[string]string{"key": "one"}) == workflowProbeKey("model", map[string]string{"key": "two"}) {
		t.Fatal("credential/config change retained old probe")
	}
}

func TestTaskWorkflowPreflightProbesLocalModelAndMCPWithoutToolExecution(t *testing.T) {
	s, _, row, task, ctx, _ := workflowFixture(t)
	s.skillDir = t.TempDir()
	var modelCalls, lists, operations atomic.Int32
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/v1/messages" {
			modelCalls.Add(1)
			fmt.Fprint(w, `{"id":"probe","type":"message","role":"assistant","model":"owned-probe","content":[{"type":"text","text":"OK"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
			return
		}
		if r.Method != http.MethodPost {
			w.WriteHeader(202)
			return
		}
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.NewDecoder(r.Body).Decode(&req) != nil {
			w.WriteHeader(400)
			return
		}
		var result any
		switch req.Method {
		case "initialize":
			result = map[string]any{"protocolVersion": "2024-11-05", "capabilities": map[string]any{"tools": map[string]any{}}, "serverInfo": map[string]any{"name": "owned-probe", "version": "1"}}
		case "tools/list":
			lists.Add(1)
			result = map[string]any{"tools": []any{map[string]any{"name": "owned_noop", "description": "not called by preflight", "inputSchema": map[string]any{"type": "object", "properties": map[string]any{}}}}}
		case "notifications/initialized":
			w.WriteHeader(202)
			return
		default:
			operations.Add(1)
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": req.ID, "result": result})
	}))
	defer fixture.Close()
	profile := db.LLMProfile{Name: "Owned preflight fixture", Format: "anthropic", BaseURL: fixture.URL, APIKey: "synthetic-probe-only", Model: "owned-probe"}
	pid, err := s.m.pg.SaveProfile(&profile)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.SetActiveProfile(pid); err != nil {
		t.Fatal(err)
	}
	for role := range workflowRoleTools {
		actor, _ := s.m.pg.GetAgentByKey(role)
		if actor != nil {
			_ = s.m.pg.SetAgentVisibilityKind(actor.ID, "mcp", nil)
			_ = s.m.pg.SetAgentSkillVisibility(actor.ID, nil)
		}
	}
	id, err := s.m.pg.SaveMCP(&db.MCPServer{Name: "owned-preflight", Transport: "http", URL: fixture.URL + "/mcp", Enabled: true, Args: json.RawMessage(`[]`), Env: json.RawMessage(`{}`)})
	if err != nil {
		t.Fatal(err)
	}
	pentest, _ := s.m.pg.GetAgentByKey("pentest")
	_ = s.m.pg.SetAgentVisibilityKind(pentest.ID, "mcp", []int64{id})
	if _, err = s.taskWorkflowView(ctx, row, task); err != nil {
		t.Fatal(err)
	}
	if modelCalls.Load() != 0 || lists.Load() != 0 {
		t.Fatal("status polling launched network probes")
	}
	if !s.startWorkflowPreflight() {
		t.Fatal("preflight not started")
	}
	deadline := time.Now().Add(8 * time.Second)
	for {
		if !s.workflowProbeRunning.Load() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("local preflight did not finish")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if modelCalls.Load() != 1 || lists.Load() != 1 || operations.Load() != 0 {
		t.Fatalf("wrong probe calls model=%d list=%d operations=%d", modelCalls.Load(), lists.Load(), operations.Load())
	}
	for _, cap := range s.taskWorkflowCapabilities() {
		if cap["agent_key"] == "pentest" {
			if cap["model_probe"].(workflowProbe).State != "ready" {
				t.Fatal("successful model probe not visible")
			}
			m := cap["mcps"].([]map[string]any)
			if len(m) != 1 || m[0]["probe"].(workflowProbe).State != "ready" {
				t.Fatal("successful MCP probe not visible")
			}
		}
	}
}
