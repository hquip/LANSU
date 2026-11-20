package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"lansu/agent"
	"lansu/db"
	"xbai/scope"
)

func executorAnalysisFixture(t *testing.T) (*Server, *db.Conversation, *db.AgentTaskRun, *Task, int64, context.Context, db.ResearchItem) {
	t.Helper()
	s, c, root := managedTaskFixture(t)
	_, frame, err := s.delegationCaller(root)
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTaskWithOptions("Owned local executor fixture", "Analyze only supplied material", db.TaskCreateOptions{WorkerCount: 1, AgentTask: &db.AgentTaskInput{ConversationID: c.ID, RootRunID: frame.RunID, RequestKey: "executor-fixture", ExecutionAgent: "pentest", Acceptance: []string{"Independent analysis handed to both recipients"}, CaptureRequired: false, ExecutorAnalysisEnabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	row, err := s.m.pg.AgentTaskRun(taskID)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.m.SetTaskStatus(task.ID, "running"); err != nil {
		t.Fatal(err)
	}
	intent, err := task.Store.AddIntent(map[string]any{"summary": "Analyze local fixture"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if err = task.Store.SetIntentState(intent, "running"); err != nil {
		t.Fatal(err)
	}
	ctx := s.engine.execContextFor(s.ctx, task.ID)
	_, cancel := context.WithCancelCause(ctx)
	s.engine.registerWork(intent, cancel)
	t.Cleanup(func() { _, finish := s.engine.detachWork(intent); finish(nil) })
	ctx = agent.WithRunInfo(ctx, agent.RunInfo{TaskID: row.TaskID, ExplorationID: task.ExpID, IntentID: intent})
	item, err := s.m.pg.SaveResearchItem(ctx, row.TaskID, "feature", "owned-feature", 0, db.ResearchPayload{Title: "Local calculation", State: "open", Purpose: "Compute local total", NormalFlow: []string{"input -> Number -> multiplication"}})
	if err != nil {
		t.Fatal(err)
	}
	s.delegationOnce.Do(func() { s.delegationSlots = make(chan struct{}, 2) })
	s.delegationSlots <- struct{}{}
	s.delegationSlots <- struct{}{}
	return s, c, row, task, intent, ctx, item
}

func executorTool(t *testing.T, s *Server, name string, ctx context.Context, args any) (string, error) {
	t.Helper()
	body, _ := json.Marshal(args)
	for _, tool := range s.executorAnalysisTools() {
		if tool.Spec().Name == name {
			return tool.Call(ctx, string(body), scope.Scope{})
		}
	}
	t.Fatal("executor tool missing")
	return "", nil
}

func TestExecutorAnalysisRequestsAreOwnedByAutoAndTraceableToPentest(t *testing.T) {
	s, c, row, task, intent, ctx, item := executorAnalysisFixture(t)
	if !row.ExecutorAnalysisEnabled || row.ExecutionAgent != "pentest" {
		t.Fatal("cooperative pentest has no scoped dispatch authority")
	}
	for _, role := range []string{"js_analyst", "component_analyst"} {
		output, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": role, "instruction": "Analyze supplied local feature only", "record_ids": []int64{item.ID}, "request_key": "same-logical-request-" + role})
		if err != nil {
			t.Fatal(err)
		}
		var job db.AgentDelegation
		if json.Unmarshal([]byte(output), &job) != nil {
			t.Fatal("invalid job")
		}
		if job.ParentConversationID != c.ID || job.AnalysisTaskID == nil || *job.AnalysisTaskID != row.TaskID || job.RequestedByIntentID == nil || *job.RequestedByIntentID != intent || job.RequestedByAgent != "pentest" {
			t.Fatal("dispatch provenance or Auto ownership lost")
		}
		again, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": role, "instruction": "Analyze supplied local feature only", "record_ids": []int64{item.ID}, "request_key": "same-logical-request-" + role})
		if err != nil {
			t.Fatal(err)
		}
		var repeat db.AgentDelegation
		_ = json.Unmarshal([]byte(again), &repeat)
		if repeat.ID != job.ID {
			t.Fatal("executor retry created another child")
		}
	}
	jobs, err := s.m.pg.ListAgentDelegations(c.ID)
	if err != nil || len(jobs) != 2 {
		t.Fatal("Auto cannot observe executor's independent requests", err)
	}
	if msg, err := s.engine.pendingExecutorAnalysis(row.TaskID, intent); err != nil || !strings.Contains(msg, "get_task_analysis_result") {
		t.Fatal("executor can finish while its requested analyses are uncollected", err)
	}
	if _, err = executorTool(t, s, "list_task_analysis_materials", ctx, map[string]any{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(task.ID, fmt.Sprint(row.TaskID)) {
		t.Fatal("fixture mismatch")
	}
}

func TestExecutorAnalysisDualCollectionCopiesRealFilesWithoutCollectingForAuto(t *testing.T) {
	s, c, row, _, intent, ctx, item := executorAnalysisFixture(t)
	output, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": "js_analyst", "instruction": "Return local fixture result", "record_ids": []int64{item.ID}})
	if err != nil {
		t.Fatal(err)
	}
	var job db.AgentDelegation
	_ = json.Unmarshal([]byte(output), &job)
	parent := filepath.Join(s.m.dir, "sessions", s.convBusyKey(c.ID))
	for _, name := range job.OutputFiles {
		file := filepath.Join(parent, "delegations", fmt.Sprint(job.ID), name)
		if err = os.MkdirAll(filepath.Dir(file), 0700); err != nil {
			t.Fatal(err)
		}
		if err = os.WriteFile(file, []byte(`{"fixture":"real saved output"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.m.pg.FinishAgentDelegation(job.ID, "completed", "Local fixture analysis complete", "", nil); err != nil {
		t.Fatal(err)
	}
	output, err = executorTool(t, s, "get_task_analysis_result", ctx, map[string]any{"delegation_id": job.ID})
	if err != nil {
		t.Fatal(err)
	}
	var result struct {
		Files []struct {
			Path string `json:"path"`
		} `json:"artifacts"`
		Auto     bool `json:"auto_collected"`
		Executor bool `json:"executor_collected"`
	}
	_ = json.Unmarshal([]byte(output), &result)
	if result.Auto || !result.Executor || len(result.Files) != 2 {
		t.Fatal("executor read falsely collected Auto's result")
	}
	for _, f := range result.Files {
		body, err := os.ReadFile(filepath.Join(s.m.dir, "tasks", fmt.Sprint(row.TaskID), fmt.Sprintf("i%d", intent), filepath.FromSlash(f.Path)))
		if err != nil || !strings.Contains(string(body), "real saved output") {
			t.Fatal("executor did not receive actual output bytes", err)
		}
	}
	if msg, err := s.engine.pendingExecutorAnalysis(row.TaskID, intent); err != nil || msg != "" {
		t.Fatal("consumed analysis still blocks executor finish", err)
	}
	if err = s.m.pg.DeliverAgentDelegation(job.ID); err != nil {
		t.Fatal(err)
	}
	stored, _ := s.m.pg.AgentDelegation(job.ID)
	if !stored.Delivered || !stored.ExecutorCollected {
		t.Fatal("dual collection receipts missing")
	}
}

func TestExecutorAnalysisRejectsForeignContextLegacySingleAndLeafRoles(t *testing.T) {
	s, _, row, task, intent, ctx, item := executorAnalysisFixture(t)
	args := map[string]any{"agent_key": "js_analyst", "instruction": "Analyze local fixture", "record_ids": []int64{item.ID}}
	if _, err := executorTool(t, s, "request_task_analysis", context.Background(), args); err == nil {
		t.Fatal("unbound caller gained task authority")
	}
	args["task_id"] = "99999"
	if _, err := executorTool(t, s, "request_task_analysis", ctx, args); err == nil {
		t.Fatal("model-supplied task override accepted")
	}
	delete(args, "task_id")
	args["agent_key"] = "pentest"
	if _, err := executorTool(t, s, "request_task_analysis", ctx, args); err == nil {
		t.Fatal("executor gained unrestricted delegation")
	}
	args["agent_key"] = "js_analyst"
	if _, err := s.m.pg.Exec(`UPDATE agent_task_runs SET executor_analysis_enabled=false WHERE task_id=$1`, row.TaskID); err != nil {
		t.Fatal(err)
	}
	if _, err := executorTool(t, s, "request_task_analysis", ctx, args); err == nil {
		t.Fatal("legacy/single task gained dispatch permissions")
	}
	if _, err := s.m.pg.Exec(`UPDATE agent_task_runs SET executor_analysis_enabled=true WHERE task_id=$1`, row.TaskID); err != nil {
		t.Fatal(err)
	}
	if err := s.m.SetTaskPaused(task.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := executorTool(t, s, "request_task_analysis", ctx, args); err == nil {
		t.Fatal("dispatch resumed paused task")
	}
	if !task.lifecycleSnapshot().Paused {
		t.Fatal("task resumed")
	}
	if _, err := s.m.pg.Exec(`UPDATE agent_task_runs SET execution_agent='js_analyst' WHERE task_id=$1`, row.TaskID); err != nil {
		t.Fatal(err)
	}
	if _, _, _, err := s.executorAnalysisCaller(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: row.TaskID, IntentID: intent})); err == nil {
		t.Fatal("analysis leaf gained recursive dispatch")
	}
}

func TestExecutorAnalysisWatchTracksBothReceiptsWithoutReadNoise(t *testing.T) {
	s, c, row, _, intent, ctx, item := executorAnalysisFixture(t)
	before, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{fmt.Sprint(row.TaskID)})
	if err != nil {
		t.Fatal(err)
	}
	task := s.m.ResolveTask(fmt.Sprint(row.TaskID))
	if _, err = task.Store.AppendActivity(db.Activity{NodeID: &intent, Kind: "tool_result", Tool: "Read", Summary: "Read local file"}); err != nil {
		t.Fatal(err)
	}
	after, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil || before.cursor() != after.cursor() {
		t.Fatal("ordinary file reads wake the controller unnecessarily", err)
	}
	output, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": "js_analyst", "instruction": "Analyze fixture", "record_ids": []int64{item.ID}})
	if err != nil {
		t.Fatal(err)
	}
	var job db.AgentDelegation
	_ = json.Unmarshal([]byte(output), &job)
	_ = s.m.pg.FinishAgentDelegation(job.ID, "completed", "fixture result", "", nil)
	_ = s.m.pg.DeliverAgentDelegation(job.ID)
	seen, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil || len(seen.Delegations) != 1 || len(seen.readyResults()) != 0 {
		t.Fatal("Auto collected result was either lost before executor read or offered twice", err)
	}
	if _, err = s.m.pg.Exec(`UPDATE agent_delegations SET executor_collected=true WHERE id=$1`, job.ID); err != nil {
		t.Fatal(err)
	}
	collected, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil || len(collected.Delegations) != 0 || seen.cursor() == collected.cursor() {
		t.Fatal("second recipient collection did not notify Auto", err)
	}
}
