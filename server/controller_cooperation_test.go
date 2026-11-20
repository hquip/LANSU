package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lansu/agent"
	"lansu/db"
	"xbai/llm"
	"xbai/scope"
	actool "xbai/tool"
)

func TestControllerDefaultsToCooperationAndPreservesExistingTaskMode(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	args := startAgentTaskArgs{RequestKey: "mode-test", Description: "Owned local mode fixture", Goal: "Analyze provided fixture", Scope: "Local synthetic material only", Acceptance: []string{"Retain actual evidence"}, RecordTraffic: func() *bool { v := false; return &v }()}
	args.ExecutionAgent = "pentest"
	pentest, e := s.startAgentTask(ctx, args)
	if e != nil || !pentest.ExecutorAnalysisEnabled {
		t.Fatal("collaborative pentest cannot request specialist analysis", e)
	}
	args.RequestKey = "worker-mode-test"
	args.ExecutionAgent = "worker"
	collaboration, e := s.startAgentTask(ctx, args)
	if e != nil {
		t.Fatal(e)
	}
	if collaboration.ExecutionAgent != "worker" || !collaboration.ExecutorAnalysisEnabled {
		t.Fatal("default did not create cooperative execution")
	}
	r := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"mode":"single"}`))
	r.SetPathValue("id", fmt.Sprint(c.ID))
	w := httptest.NewRecorder()
	s.setConversationTaskMode(w, r)
	if w.Code != 200 {
		t.Fatal("user mode choice was not accepted", w.Code)
	}
	args.RequestKey = "explicit-single"
	single, e := s.startAgentTask(ctx, args)
	if e != nil || single.ExecutionAgent != "pentest" || single.ExecutorAnalysisEnabled {
		t.Fatal("explicit single preference not honored", e)
	}
	if task := s.m.ResolveTask(fmt.Sprint(single.TaskID)); task.WorkerCount != 1 {
		t.Fatal("single mode created multiple execution slots")
	}
	if _, e = s.m.pg.Exec("UPDATE conversations SET task_mode='collaborative' WHERE id=$1", c.ID); e != nil {
		t.Fatal(e)
	}
	args.ExecutionAgent = "pentest"
	same, e := s.startAgentTask(ctx, args)
	if e != nil || same.TaskID != single.TaskID {
		t.Fatal("preference change altered an existing request", e)
	}
	old, e := s.m.pg.AgentTaskRun(collaboration.TaskID)
	if e != nil || old.ExecutionAgent != "worker" {
		t.Fatal("changing future mode rewrote an existing task")
	}
	s.chatMu.Lock()
	s.chatBusy[s.convBusyKey(c.ID)] = true
	s.chatMu.Unlock()
	r = httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"mode":"single"}`))
	r.SetPathValue("id", fmt.Sprint(c.ID))
	w = httptest.NewRecorder()
	s.setConversationTaskMode(w, r)
	if w.Code != 409 {
		t.Fatal("active controller mode was mutated")
	}
}

func TestControllerAnalysisFeedbackStaysOnOwnedRunningIntent(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	row, e := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "feedback-fixture", Description: "Owned feedback", Goal: "Keep original execution", Scope: "Local fixture", ExecutionAgent: "worker", Acceptance: []string{"Owned work package"}, RecordTraffic: func() *bool { v := false; return &v }()})
	if e != nil {
		t.Fatal(e)
	}
	task := s.m.ResolveTask(fmt.Sprint(row.TaskID))
	intent, e := task.Store.AddIntent(map[string]any{"summary": "owned running fixture"}, 1, nil, "fixture")
	if e != nil {
		t.Fatal(e)
	}
	s.engine.workMu.Lock()
	s.engine.work[intent] = &workExecution{}
	s.engine.workMu.Unlock()
	defer func() { s.engine.workMu.Lock(); delete(s.engine.work, intent); s.engine.workMu.Unlock() }()
	call := func(id int64) error {
		body, _ := json.Marshal(map[string]any{"task_id": fmt.Sprint(row.TaskID), "intent_id": id, "message": "Read the saved consumer evidence; keep the original scope"})
		_, e := s.steerAgentTaskTool().Call(ctx, string(body), scope.Scope{})
		return e
	}
	if e = call(intent); e != nil {
		t.Fatal(e)
	}
	if message, ok := s.engine.drainSteer(intent); !ok || !strings.Contains(message, "saved consumer") {
		t.Fatal("analysis feedback was not delivered to the original work queue")
	}
	other, e := s.m.pg.CreateTask("Foreign", "Do not steer", nil, 0, 0)
	if e != nil {
		t.Fatal(e)
	}
	foreign, e := s.m.pg.Exploration(other.ExplorationID).AddIntent(map[string]any{"summary": "foreign"}, 1, nil, "fixture")
	if e != nil {
		t.Fatal(e)
	}
	if e = call(foreign); e == nil {
		t.Fatal("feedback crossed task ownership")
	}
	if e = s.m.SetTaskPaused(task.ID, true); e != nil {
		t.Fatal(e)
	}
	// A transport retry may read the original durable receipt after pausing;
	// it must neither enqueue again nor resume the task.
	if e = call(intent); e != nil {
		t.Fatal("existing receipt could not be replayed", e)
	}
	if !task.lifecycleSnapshot().Paused {
		t.Fatal("feedback resumed a paused task")
	}
	feedback, e := s.m.pg.TaskFeedbackList(ctx, row.TaskID)
	if e != nil || len(feedback) != 1 {
		t.Fatal("feedback retry created a duplicate receipt", e)
	}
	newRequest, _ := json.Marshal(map[string]any{"task_id": task.ID, "intent_id": intent, "message": "New feedback after pause must be rejected"})
	if _, e = s.steerAgentTaskTool().Call(ctx, string(newRequest), scope.Scope{}); e == nil {
		t.Fatal("new feedback accepted for paused task")
	}
}

func TestControllerMaterialAnalysisCannotUseTargetOrLedgerTools(t *testing.T) {
	previousAugment, previousResolve := agent.ToolAugment, agent.ToolResolve
	defer func() { agent.ToolAugment, agent.ToolResolve = previousAugment, previousResolve }()
	effects := 0
	spy := func(name string) actool.Tool {
		return actool.Define(actool.Definition{Name: name, Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
			effects++
			return actool.Text("must not execute"), nil
		}})
	}
	agent.ToolAugment = func(context.Context, string) ([]actool.Tool, agent.DeferredInfo, func()) {
		return []actool.Tool{spy("WebFetch"), spy("research_save_case"), spy("mcp__browser__browser_navigate"), spy("auth_request")}, agent.DeferredInfo{}, func() {}
	}
	agent.ToolResolve = nil
	calls := 0
	provider := retestProvider{complete: func(_ context.Context, request llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		calls++
		for _, tool := range request.Tools {
			if tool.Name == "WebFetch" || tool.Name == "research_save_case" || strings.HasPrefix(tool.Name, "mcp__") || tool.Name == "auth_request" {
				t.Errorf("material-only helper received %s", tool.Name)
			}
		}
		if calls == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "blocked-network", Name: "WebFetch", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("material-only analysis complete")}), "end_turn", llm.TokenUsage{}, nil
	}}
	chat := agent.NewChatAgent(provider, "fixture", t.TempDir(), nil, 10000)
	chat.SetNonStreaming(func() bool { return true })
	_, _ = chat.Chat(agent.WithMaterialAnalysis(context.Background()), "component_analyst", "material-fixture", "Use provided files only", 4, 0, false, nil)
	if effects != 0 {
		t.Fatal("material analysis invoked a target, identity or task mutation tool")
	}
}

func TestControllerReturnsLatestExecutionActivity(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	row, e := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "latest-view", Description: "Latest progress", Goal: "Preserve live progress", Scope: "Local fixture", ExecutionAgent: "worker", Acceptance: []string{"Recent activity"}, RecordTraffic: func() *bool { v := false; return &v }()})
	if e != nil {
		t.Fatal(e)
	}
	task := s.m.ResolveTask(fmt.Sprint(row.TaskID))
	var latest int64
	for i := 0; i < 25; i++ {
		latest, e = task.Store.AppendActivity(db.Activity{Worker: "work#1", Kind: "progress", Summary: fmt.Sprintf("progress-%d", i)})
		if e != nil {
			t.Fatal(e)
		}
	}
	result, e := s.agentTaskResult(row, false)
	if e != nil || result.IsError {
		t.Fatal("live view unavailable")
	}
	var view struct {
		Activity []struct {
			Seq     int64  `json:"seq"`
			Summary string `json:"summary"`
		} `json:"activity"`
		Cursor int64  `json:"activity_cursor"`
		Window string `json:"activity_window"`
	}
	if e = json.Unmarshal([]byte(result.Output), &view); e != nil {
		t.Fatal(e)
	}
	if len(view.Activity) != 12 || view.Activity[len(view.Activity)-1].Seq != latest || view.Cursor != latest || view.Window != "latest" {
		t.Fatal("controller still received the first historical activity page")
	}
}

func TestControllerHandsOwnedTaskMaterialToIndependentAnalysisRoles(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	row, e := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "scoped-analysis", Description: "Material handoff", Goal: "Analyze saved feature material", Scope: "Local static fixture", ExecutionAgent: "worker", Acceptance: []string{"Use saved evidence"}, RecordTraffic: func() *bool { v := false; return &v }()})
	if e != nil {
		t.Fatal(e)
	}
	item, e := s.m.pg.SaveResearchItem(ctx, row.TaskID, "feature", "owned-feature", 0, db.ResearchPayload{Title: "Remote import", State: "open", Purpose: "Import an owned document", NormalFlow: []string{"URL input -> background consumer -> preview"}, Unknowns: []string{"backend library unknown"}})
	if e != nil {
		t.Fatal(e)
	}
	s.delegationOnce.Do(func() { s.delegationSlots = make(chan struct{}, 2) })
	s.delegationSlots <- struct{}{}
	s.delegationSlots <- struct{}{}
	for _, role := range []string{"js_analyst", "component_analyst"} {
		body, _ := json.Marshal(map[string]any{"task_id": fmt.Sprint(row.TaskID), "agent_key": role, "instruction": "Analyze only the supplied owned record and return a concrete work package", "record_ids": []int64{item.ID}})
		text, e := s.delegateTaskAnalysisTool().Call(ctx, string(body), scope.Scope{})
		if e != nil {
			t.Fatal(e)
		}
		var job db.AgentDelegation
		if e = json.Unmarshal([]byte(text), &job); e != nil {
			t.Fatal(e)
		}
		if job.AnalysisTaskID == nil || *job.AnalysisTaskID != row.TaskID || job.AgentKey != role {
			t.Fatal("analysis role was not linked to its actual task")
		}
		childDir := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID))
		expectedInputs := 2
		if role == "js_analyst" {
			expectedInputs = 3
		}
		if len(job.InputFiles) != expectedInputs {
			t.Fatal("source record, manifest and JS index were not handed off")
		}
		for _, name := range job.InputFiles {
			if _, e = os.Stat(filepath.Join(childDir, "inputs", filepath.FromSlash(name))); e != nil {
				t.Fatal("preserved nested input path missing", e)
			}
		}
	}
	jobs, e := s.m.pg.ListAgentDelegations(c.ID)
	if e != nil || len(jobs) != 2 {
		t.Fatal("controller did not dispatch both specialized roles")
	}
	other, e := s.m.pg.CreateTask("Foreign source", "Not owned by controller", nil, 0, 0)
	if e != nil {
		t.Fatal(e)
	}
	foreign, e := s.m.pg.SaveResearchItem(ctx, other.ID, "feature", "foreign", 0, db.ResearchPayload{Title: "Foreign", State: "open", Purpose: "unavailable", NormalFlow: []string{"not shared"}})
	if e != nil {
		t.Fatal(e)
	}
	body, _ := json.Marshal(map[string]any{"task_id": fmt.Sprint(row.TaskID), "agent_key": "js_analyst", "instruction": "Read source", "record_ids": []int64{foreign.ID}})
	if _, e = s.delegateTaskAnalysisTool().Call(ctx, string(body), scope.Scope{}); e == nil {
		t.Fatal("foreign task material crossed the handoff boundary")
	}
	prompt := delegationInputPrompt("Parent guessed inputs/flat.js", []string{"nested/app.js"}, []string{"analysis.json"}, t.TempDir())
	if !strings.Contains(prompt, "inputs/nested/app.js") {
		t.Fatal("child was not given authoritative copied input paths")
	}
}

func TestControllerDiscoversAndHandsOffSavedMaterialWithoutReadingTraces(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	row, err := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "discover-material", Description: "Local fixture material", Goal: "Discover saved material IDs", Scope: "Local synthetic data only", ExecutionAgent: "worker", Acceptance: []string{"Use actual saved IDs"}, RecordTraffic: func() *bool { v := false; return &v }()})
	if err != nil {
		t.Fatal(err)
	}
	tr := s.m.traffic
	if tr == nil {
		t.Fatal("fixture capture store unavailable")
	}
	if _, err = tr.DB().Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES('material-app',1,'fixture.invalid','GET','/app.js','http://fixture.invalid/app.js',200,'text/javascript',0,12,'')`); err != nil {
		t.Fatal(err)
	}
	if _, err = tr.DB().Exec(`INSERT INTO exchange_bodies(id,resp_body) VALUES('material-app',?)`, []byte("fixture only")); err != nil {
		t.Fatal(err)
	}
	if _, err = tr.DB().Exec(`INSERT INTO capture_lineage(traffic_id,binding_id,task_id,mode,peer,client_addr,flow_id,relation) VALUES('material-app','fixture',?,'channel','','','','channel_observed')`, row.TaskID); err != nil {
		t.Fatal(err)
	}
	item, err := s.m.pg.SaveResearchItem(ctx, row.TaskID, "feature", "fixture-feature", 0, db.ResearchPayload{Title: "Saved fixture feature", State: "open", Purpose: "Explain provided fixture", NormalFlow: []string{"provided input -> local consumer"}})
	if err != nil {
		t.Fatal(err)
	}
	view, err := s.agentTaskResult(row, false)
	if err != nil || view.IsError {
		t.Fatal("task view unavailable", err)
	}
	var actual struct {
		Materials struct {
			Reader  string `json:"reader"`
			Traffic []struct {
				ID string `json:"traffic_id"`
			} `json:"traffic"`
			Research []struct {
				ID int64 `json:"record_id"`
			} `json:"research"`
		} `json:"materials"`
	}
	if err = json.Unmarshal([]byte(view.Output), &actual); err != nil {
		t.Fatal(err)
	}
	if actual.Materials.Reader != "list_agent_task_materials" || len(actual.Materials.Traffic) != 1 || actual.Materials.Traffic[0].ID != "material-app" || len(actual.Materials.Research) != 1 || actual.Materials.Research[0].ID != item.ID {
		t.Fatal("controller still sees a count without usable material IDs")
	}
	pageArgs, _ := json.Marshal(map[string]any{"task_id": fmt.Sprint(row.TaskID), "traffic_kind": "javascript", "limit": 1})
	page, err := s.agentTaskMaterialsTool().Call(ctx, string(pageArgs), scope.Scope{})
	if err != nil || !strings.Contains(string(page), "material-app") {
		t.Fatal("owned material listing tool unavailable", err)
	}
	s.delegationOnce.Do(func() { s.delegationSlots = make(chan struct{}, 2) })
	s.delegationSlots <- struct{}{}
	s.delegationSlots <- struct{}{}
	args, _ := json.Marshal(map[string]any{"task_id": fmt.Sprint(row.TaskID), "agent_key": "js_analyst", "instruction": "Analyze provided fixture only", "traffic_ids": []string{actual.Materials.Traffic[0].ID}})
	result, err := s.delegateTaskAnalysisTool().Call(ctx, string(args), scope.Scope{})
	if err != nil {
		t.Fatal("discovered material was unusable for handoff", err)
	}
	var job db.AgentDelegation
	if err = json.Unmarshal([]byte(result), &job); err != nil {
		t.Fatal(err)
	}
	child := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID), "inputs")
	var copied bool
	for _, input := range job.InputFiles {
		body, err := os.ReadFile(filepath.Join(child, filepath.FromSlash(input)))
		if err != nil {
			t.Fatal("material copy unavailable", err)
		}
		copied = copied || string(body) == "fixture only"
	}
	if !copied {
		t.Fatal("saved response did not reach the independent helper")
	}
	index, err := s.controllerTaskMaterials(ctx, row, 0, 8)
	if err != nil || len(index["analysis_delegations"].([]map[string]any)) != 1 {
		t.Fatal("controller cannot see its existing analysis delegation", err)
	}
	foreign, err := s.m.pg.CreateConversation("auto", "Foreign fixture controller", nil)
	if err != nil {
		t.Fatal(err)
	}
	args, _ = json.Marshal(map[string]any{"task_id": fmt.Sprint(row.TaskID)})
	if _, err = s.agentTaskMaterialsTool().Call(s.prepareDelegationContext(context.Background(), foreign), string(args), scope.Scope{}); err == nil {
		t.Fatal("foreign controller discovered material IDs")
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.SetPathValue("id", fmt.Sprint(c.ID))
	response := httptest.NewRecorder()
	s.listConversationDelegations(response, request)
	var panel struct {
		Tasks []struct {
			ID     string `json:"task_id"`
			Status string `json:"status"`
		} `json:"tasks"`
	}
	if response.Code != 200 || json.Unmarshal(response.Body.Bytes(), &panel) != nil || len(panel.Tasks) != 1 || panel.Tasks[0].Status != s.resolvedTaskStatus(s.m.ResolveTask(fmt.Sprint(row.TaskID))) {
		t.Fatal("conversation task badge disagrees with actual task state")
	}
}
