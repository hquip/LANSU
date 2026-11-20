package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/llm"
)

func TestManagedExecutionCountPreferenceIdempotencyAndSingleBoundary(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	request := httptest.NewRequest(http.MethodPatch, "/", strings.NewReader(`{"mode":"collaborative","workers":2}`))
	request.SetPathValue("id", fmt.Sprint(c.ID))
	response := httptest.NewRecorder()
	s.setConversationTaskMode(response, request)
	if response.Code != 200 {
		t.Fatal("new-task preference failed", response.Code, response.Body.String())
	}
	stored, _ := s.m.pg.GetConversation(c.ID)
	if stored.TaskWorkers != 2 {
		t.Fatal("preference not persisted")
	}
	args := startAgentTaskArgs{RequestKey: "parallel-local", Description: "Local independent work", Goal: "Analyze two independent saved fixtures", Scope: "Saved local files only", ExecutionAgent: "pentest", Acceptance: []string{"Both independent fixtures summarized"}, RecordTraffic: func() *bool { v := false; return &v }()}
	row, err := s.startAgentTask(ctx, args)
	if err != nil {
		t.Fatal(err)
	}
	task := s.m.ResolveTask(fmt.Sprint(row.TaskID))
	if task.WorkerCount != 2 || managedTaskSeedFirst("pentest", 2) {
		t.Fatal("parallel role still forced into the one-seed path")
	}
	_, _ = s.m.pg.Exec(`UPDATE conversations SET task_workers=4 WHERE id=$1`, c.ID)
	replay, err := s.startAgentTask(ctx, args)
	if err != nil || replay.TaskID != row.TaskID || task.WorkerCount != 2 {
		t.Fatal("preference update changed an existing task", err)
	}
	four := 4
	args.WorkerCount = &four
	if _, err = s.startAgentTask(ctx, args); err == nil {
		t.Fatal("same request key accepted different explicit concurrency")
	}
	args.RequestKey = "single-local"
	_, _ = s.m.pg.Exec(`UPDATE conversations SET task_mode='single' WHERE id=$1`, c.ID)
	if _, err = s.startAgentTask(ctx, args); err == nil {
		t.Fatal("single mode accepted concurrent execution")
	}
	for _, n := range []int{0, -1, 51} {
		args.WorkerCount = &n
		if _, err = s.startAgentTask(ctx, args); err == nil {
			t.Fatal("invalid execution count accepted", n)
		}
	}
	args.WorkerCount = nil
	single, err := s.startAgentTask(ctx, args)
	if err != nil || s.m.ResolveTask(fmt.Sprint(single.TaskID)).WorkerCount != 1 {
		t.Fatal("single fallback broken", err)
	}
}

func TestExecutionSnapshotsRequireLiveHandlesAndStayWithinConversation(t *testing.T) {
	s, c, row, task, intent, ctx, _ := executorAnalysisFixture(t)
	if _, err := s.m.pg.Exec(`UPDATE exploration_nodes SET owner='work#1' WHERE id=$1`, intent); err != nil {
		t.Fatal(err)
	}
	view, err := s.taskExecutionSnapshot(ctx, row, task)
	if err != nil || view.Running != 1 || len(view.Slots) != 1 || view.Slots[0].IntentID == nil || *view.Slots[0].IntentID != intent {
		t.Fatal("live executor hidden", view, err)
	}
	apiRequest := httptest.NewRequest(http.MethodGet, "/", nil)
	apiRequest.SetPathValue("id", fmt.Sprint(c.ID))
	response := httptest.NewRecorder()
	s.listConversationDelegations(response, apiRequest)
	if response.Code != 200 || !strings.Contains(response.Body.String(), `"execution"`) {
		t.Fatal("owner panel missing execution snapshot", response.Code)
	}
	executions, err := s.conversationExecutions(ctx)
	if err != nil || len(executions[c.ID]) != 1 {
		t.Fatal("left rail lost task", err)
	}
	foreign, _ := s.m.pg.CreateConversation("auto", "Other controller", nil)
	defer s.m.pg.DeleteConversation(foreign.ID)
	if len(executions[foreign.ID]) != 0 {
		t.Fatal("foreign task attached to wrong owner")
	}
	_, done := s.engine.detachWork(intent)
	done(nil)
	view, err = s.taskExecutionSnapshot(ctx, row, task)
	if err != nil || view.Running != 0 || view.Slots[0].IntentID != nil {
		t.Fatal("stale persisted intent shown as running", err)
	}
}

func TestManagedPentestSlotsExecuteDistinctLocalIntentsConcurrently(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	_, frame, _ := s.delegationCaller(ctx)
	task, err := s.m.CreateTaskWithOptions("Parallel local fixtures", "Summarize separate local fixtures", db.TaskCreateOptions{WorkerCount: 2, AgentTask: &db.AgentTaskInput{ConversationID: c.ID, RootRunID: frame.RunID, RequestKey: "parallel-native-fixture", ExecutionAgent: "pentest", Acceptance: []string{"Both independent local fixtures handled"}, ExecutorAnalysisEnabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.m.SetTaskStatus(task.ID, "running")
	for i := 0; i < 2; i++ {
		if _, err = task.Store.AddIntent(map[string]any{"summary": fmt.Sprintf("Local independent fixture %d; no target operations", i)}, 1, nil, "fixture"); err != nil {
			t.Fatal(err)
		}
	}
	previousAugment, previousResolve := agent.ToolAugment, agent.ToolResolve
	agent.ToolAugment, agent.ToolResolve = nil, nil
	t.Cleanup(func() { agent.ToolAugment, agent.ToolResolve = previousAugment, previousResolve })
	arrived := make(chan int64, 2)
	release := make(chan struct{})
	var once sync.Once
	defer once.Do(func() { close(release) })
	var mu sync.Mutex
	turns := map[int64]int{}
	provider := retestProvider{complete: func(callCtx context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		id := agent.RunInfoFrom(callCtx).IntentID
		mu.Lock()
		turn := turns[id]
		turns[id]++
		mu.Unlock()
		if turn == 0 {
			arrived <- id
			select {
			case <-release:
			case <-callCtx.Done():
				return llm.ChatMessage{}, "", llm.TokenUsage{}, callCtx.Err()
			}
			raw := json.RawMessage(`{"status":"blocked","summary":"Owned scheduler fixture reached its barrier","blocker":"Intent deliberately stops after local scheduling verification","resume_condition":"New explicit local fixture test"}`)
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: fmt.Sprintf("checkpoint-%d", id), Name: "save_investigation_progress", Input: raw}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Local independent scheduler fixture observed")}), "end_turn", llm.TokenUsage{}, nil
	}}
	worker := agent.NewWorker(provider, "local-fixture", s.m.dir, nil, 0, 5)
	worker.SetExecutionRole("pentest")
	worker.SetNonStreaming(func() bool { return true })
	workCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	finished := make(chan bool, 2)
	for i := 1; i <= 2; i++ {
		name := fmt.Sprintf("work#%d", i)
		go func() { finished <- s.engine.runWorkerStep(workCtx, task, name, worker) }()
	}
	ids := map[int64]bool{}
	for i := 0; i < 2; i++ {
		select {
		case id := <-arrived:
			if id == 0 || ids[id] {
				t.Fatal("same intent was claimed twice", id)
			}
			ids[id] = true
		case <-workCtx.Done():
			t.Fatal("slots did not overlap")
		}
	}
	row, _ := s.m.pg.AgentTaskRun(func() int64 { var id int64; fmt.Sscan(task.ID, &id); return id }())
	view, err := s.taskExecutionSnapshot(ctx, row, task)
	if err != nil || view.Running != 2 || view.Configured != 2 {
		t.Fatal("parallel execution not visible", view, err)
	}
	once.Do(func() { close(release) })
	for i := 0; i < 2; i++ {
		select {
		case claimed := <-finished:
			if !claimed {
				t.Fatal("worker did not claim an intent")
			}
		case <-workCtx.Done():
			t.Fatal("local executions failed to settle")
		}
	}
}
