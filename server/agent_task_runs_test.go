package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"io"
	"iter"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/config"
	"xbai/llm"
	"xbai/sandbox"
	"xbai/scope"
	actool "xbai/tool"
)

type taskReviewFixtureProvider struct {
	evidence int64
	verdict  string
	calls    atomic.Int32
}

func (p *taskReviewFixtureProvider) Complete(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	if p.calls.Add(1) == 1 && p.verdict != "" {
		args, _ := json.Marshal(map[string]any{"verdict": p.verdict, "note": "Synthetic fixture response and task acceptance were independently inspected", "evidence_ids": []int64{p.evidence}})
		return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "review-proof", Name: "record_agent_task_review", Input: args}}), "tool_use", llm.TokenUsage{}, nil
	}
	return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Synthetic review complete")}), "end_turn", llm.TokenUsage{}, nil
}
func (p *taskReviewFixtureProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func managedTaskFixture(t *testing.T) (*Server, *db.Conversation, context.Context) {
	t.Helper()
	expected := os.Getenv("LANSU_TEST_EXPECT_DATABASE")
	if !strings.HasPrefix(expected, "lansu_startup_test_") {
		t.Skip("explicit verified isolated test database required")
	}
	dsn, _, err := db.DSN()
	if err != nil {
		t.Fatal("isolated DSN required")
	}
	check, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal("isolated database unavailable")
	}
	var actual string
	err = check.QueryRow(`SELECT current_database()`).Scan(&actual)
	check.Close()
	if err != nil || actual != expected {
		t.Fatal("test database identity mismatch")
	}
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	s := &Server{m: m, ctx: ctx, skillDir: t.TempDir(), engine: NewEngine(m), chatBusy: map[string]bool{}, chatCancel: map[string]context.CancelCauseFunc{}, taskAgents: map[string]*taskAgentBundle{}, profChatAgents: map[int64]*agent.ChatAgent{}}
	originalAugment, originalResolve := agent.ToolAugment, agent.ToolResolve
	existingTasks := make(map[string]bool)
	for _, task := range m.List() {
		existingTasks[task.ID] = true
	}
	restoreConcurrency := restoreConcurrencySetting(t, m)
	var conversationID int64
	t.Cleanup(func() {
		cancel()
		s.engine.Shutdown()
		agent.ToolAugment, agent.ToolResolve = originalAugment, originalResolve
		tasks := m.List()
		// Delete children before parents, retaining tasks owned by other fixtures.
		sort.Slice(tasks, func(i, j int) bool {
			left, _ := strconv.ParseInt(tasks[i].ID, 10, 64)
			right, _ := strconv.ParseInt(tasks[j].ID, 10, 64)
			return left > right
		})
		for _, task := range tasks {
			if !existingTasks[task.ID] {
				if _, err := m.DeleteTask(task.ID, DeleteTaskOptions{DeleteAssets: true, DeleteFindings: true, DeleteTraffic: true, DeleteFiles: true}); err != nil {
					t.Errorf("clean up fixture task %s: %v", task.ID, err)
				}
			}
		}
		if conversationID != 0 {
			if err := m.pg.DeleteConversation(conversationID); err != nil {
				t.Errorf("clean up fixture conversation: %v", err)
			}
		}
		restoreConcurrency()
		if err := m.Close(); err != nil {
			t.Error(err)
		}
	})
	m.SetTaskControlMutex(&s.concMu)
	if err = m.SetConcurrency(true, 1); err != nil {
		t.Fatal(err)
	}
	s.engine.SetReadiness(func() bool { return true })
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	// Match New: the catalog must exist before binding migrations mark themselves complete.
	wireAgentAugment(m.pg, s.skillDir, s.hostTools, s)
	wireTools(m.pg, buildDomainReg(m.Assets()))
	seedPrompts(m.pg)
	s.seedOrchestrationTools()
	if row, _ := m.pg.GetAgentByKey("review_assistant"); row == nil {
		if _, err = m.pg.CreateAgent("review_assistant", "Synthetic reviewer", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err = m.pg.SetAgentDelegatable("review_assistant", true); err != nil {
		t.Fatal(err)
	}
	c, err := m.pg.CreateConversation("auto", "Synthetic managed workflow", nil)
	if err != nil {
		t.Fatal(err)
	}
	conversationID = c.ID
	return s, c, s.prepareDelegationContext(ctx, c)
}

func createSyntheticManagedTask(t *testing.T, s *Server, ctx context.Context, role string) (*db.AgentTaskRun, *Task) {
	t.Helper()
	if role == "pentest" {
		_, frame, e := s.delegationCaller(ctx)
		if e != nil {
			t.Fatal(e)
		}
		if _, e = s.m.pg.Exec("UPDATE conversations SET task_mode='single' WHERE id=$1", frame.ConversationID); e != nil {
			t.Fatal(e)
		}
	}
	row, err := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "synthetic-" + role, Description: "Synthetic closed-loop task", Goal: "Read only the owned local fixture and retain evidence", Scope: "http://127.0.0.1:9/owned-fixture only", ExecutionAgent: role, Acceptance: []string{"Local fixture response is retained with real execution evidence"}})
	if err != nil {
		t.Fatal(err)
	}
	task := s.m.ResolveTask(fmt.Sprint(row.TaskID))
	if task == nil {
		t.Fatal("task missing from task space")
	}
	return row, task
}

func completeSyntheticManagedTask(t *testing.T, s *Server, row *db.AgentTaskRun, task *Task) int64 {
	t.Helper()
	if err := s.m.ApplyTaskAdmission(task.ID, task.lifecycleSnapshot().Status, "running", false, "", false); err != nil {
		t.Fatal(err)
	}
	goal, err := task.Store.AddGoal(map[string]any{"text": "Read the owned fixture", "vulnclass": ""}, "synthetic")
	if err != nil {
		t.Fatal(err)
	}
	var intent int64
	err = s.m.pg.QueryRow(`SELECT id FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='open' ORDER BY id LIMIT 1`, task.ExpID).Scan(&intent)
	if err == sql.ErrNoRows {
		intent, err = task.Store.AddIntent(map[string]any{"summary": "Read the synthetic fixture"}, 1, nil, "synthetic")
	}
	if err != nil {
		t.Fatal(err)
	}
	if claimed, err := task.Store.ClaimIntent(intent, "work#1"); err != nil || !claimed {
		t.Fatal("synthetic worker could not claim its intent")
	}
	fixture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { fmt.Fprint(w, "owned-synthetic-response") }))
	defer fixture.Close()
	proxy, cert := s.taskProxy(task.ID)
	u, _ := url.Parse(proxy)
	transport := &http.Transport{Proxy: http.ProxyURL(u)}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second}
	var body []byte
	if worker := os.Getenv("LANSU_CLOSED_LOOP_TEST_WORKER"); worker != "" {
		workspace := t.TempDir()
		runner, e := sandbox.New(context.Background(), config.SandboxConfig{Backend: "wsl-docker", Worker: worker, Image: "lansu-bench:latest", Network: "none", MemoryMB: 256, TimeoutSeconds: 20}, workspace)
		if e != nil {
			t.Fatal(e)
		}
		command := fmt.Sprintf("python3 -c 'import urllib.request; print(urllib.request.urlopen(%q,timeout=10).read().decode())'", fixture.URL+"/owned")
		args, _ := json.Marshal(map[string]any{"command": command})
		callCtx := actool.WithExecutionContext(context.Background(), &actool.ExecutionContext{Env: []string{"HTTP_PROXY=" + proxy, "HTTPS_PROXY=" + proxy, "CURL_CA_BUNDLE=" + cert}})
		output, e := runner.CallHost(callCtx, "Bash", string(args), false)
		if e != nil {
			t.Fatal(e)
		}
		body = []byte(strings.TrimSpace(output))
	} else {
		response, e := client.Get(fixture.URL + "/owned")
		if e != nil {
			t.Fatal(e)
		}
		body, err = io.ReadAll(response.Body)
		response.Body.Close()
	}
	if err != nil || string(body) != "owned-synthetic-response" {
		t.Fatal("fixture response lost")
	}
	evidence, err := task.Store.AppendActivity(db.Activity{NodeID: &intent, Worker: "work#1", Kind: "tool_result", Tool: "synthetic_http", Summary: string(body), Detail: string(body)})
	if err != nil {
		t.Fatal(err)
	}
	if err = task.Store.SetNodeState(goal, "met"); err != nil {
		t.Fatal(err)
	}
	if err = task.Store.SetIntentState(intent, "done"); err != nil {
		t.Fatal(err)
	}
	if err = s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(3 * time.Second); ; {
		count, err := s.agentTaskTrafficCount(row.TaskID)
		if err != nil {
			t.Fatal(err)
		}
		if count == 1 {
			break
		}
		if time.Now().After(until) {
			t.Fatalf("task capture count=%d after observer deadline", count)
		}
		time.Sleep(10 * time.Millisecond)
	}
	return evidence
}

func TestManagedTaskClosedLoopRequiresReviewAndCollection(t *testing.T) {
	s, parent, ctx := managedTaskFixture(t)
	legacy, err := s.m.CreateTask("Existing synthetic task", "Preserve this fixture task", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.applyTaskControlWithCause(legacy, "pause", agent.AbortPausedByUser); err != nil {
		t.Fatal(err)
	}
	before := taskDTO(legacy, "paused")
	globalCapture := s.m.TrafficEnabled()
	row, task := createSyntheticManagedTask(t, s, ctx, "pentest")
	if task.WorkerCount != 1 || s.taskExecutionAgent(task.ID) != "pentest" {
		t.Fatal("solo execution role was not persisted")
	}
	if s.agentsForTask(task).workerRuntime.agentKey != "pentest" {
		t.Fatal("solo role did not reach the task model router")
	}
	if s.m.TrafficEnabled() != globalCapture {
		t.Fatal("private task capture changed global capture")
	}
	if row.CaptureBindingID == "" {
		t.Fatal("task has no capture binding")
	}
	frame := ctx.Value(delegationContextKey{}).(*delegationContext)
	hook := &delegationHook{s: s, frame: frame}
	if _, block, _ := hook.Stop(ctx, nil); len(block) == 0 {
		t.Fatal("controller ended with an unreviewed task")
	}
	if _, err = s.requestAgentTaskReview(ctx, task.ID, "native"); err == nil {
		t.Fatal("running or queued task was reviewed as finished")
	}
	evidence := completeSyntheticManagedTask(t, s, row, task)
	if _, block, _ := hook.Stop(ctx, nil); len(block) == 0 {
		t.Fatal("local done bypassed independent acceptance")
	}
	p := &taskReviewFixtureProvider{evidence: evidence, verdict: "accepted"}
	s.chatAgent = agent.NewChatAgent(p, "synthetic", s.m.dir, nil, 100000)
	s.chatAgent.SetNonStreaming(func() bool { return true })
	s.chatAgent.SetConversationHooks(s.delegationHooks)
	oldAugment, oldResolve, oldPrompt := agent.ToolAugment, agent.ToolResolve, agent.PromptOverride
	agent.ToolResolve = nil
	agent.PromptOverride = nil
	agent.ToolAugment = func(context.Context, string) ([]actool.Tool, agent.DeferredInfo, func()) {
		for _, tool := range s.managedTaskTools() {
			if tool.Spec().Name == "record_agent_task_review" {
				return []actool.Tool{tool}, agent.DeferredInfo{}, func() {}
			}
		}
		return nil, agent.DeferredInfo{}, nil
	}
	t.Cleanup(func() { agent.ToolAugment, agent.ToolResolve, agent.PromptOverride = oldAugment, oldResolve, oldPrompt })
	job, err := s.requestAgentTaskReview(ctx, task.ID, "native")
	if err != nil {
		t.Fatal(err)
	}
	for until := time.Now().Add(10 * time.Second); time.Now().Before(until); {
		job, err = s.m.pg.AgentDelegation(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.State != "queued" && job.State != "running" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.State != "completed" {
		t.Fatalf("review failed: state=%s error=%s", job.State, job.Error)
	}
	row, err = s.m.pg.AgentTaskRun(row.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if row.ReviewVerdict != "accepted" || row.Collected {
		t.Fatalf("review seal or collection incorrect: %+v", row)
	}
	result, err := s.agentTaskResult(row, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(result.Output, `"phase":"accepted"`) {
		t.Fatal("uncollected reviewer output bypassed acceptance gate")
	}
	if _, block, _ := hook.Stop(ctx, nil); len(block) == 0 {
		t.Fatal("uncollected review bypassed controller stop gate")
	}
	if _, err = s.readAgentResultTool(ctx, json.RawMessage(fmt.Sprintf(`{"delegation_id":%d}`, job.ID)), false); err != nil {
		t.Fatal(err)
	}
	row, _ = s.m.pg.AgentTaskRun(row.TaskID)
	result, err = s.agentTaskResult(row, true)
	if err != nil || result.IsError {
		t.Fatalf("collection failed: %v %v", result, err)
	}
	if !strings.Contains(result.Output, `"phase":"accepted"`) {
		t.Fatal("completed independent review was not accepted")
	}
	if _, block, _ := hook.Stop(ctx, nil); len(block) != 0 {
		t.Fatalf("completed closed loop stayed blocked: %v", block)
	}
	if !reflect.DeepEqual(before, taskDTO(legacy, "paused")) {
		t.Fatal("unrelated existing task changed")
	}
	if parent.ID != row.ConversationID {
		t.Fatal("task ownership was not retained")
	}
}

func TestManagedTaskOwnershipIdempotencyAndManualPause(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	row, task := createSyntheticManagedTask(t, s, ctx, "worker")
	duplicate, _ := createSyntheticManagedTask(t, s, ctx, "worker")
	if duplicate.TaskID != row.TaskID {
		t.Fatal("retry created a duplicate task")
	}
	foreign, err := s.m.pg.CreateConversation("auto", "Other owner", nil)
	if err != nil {
		t.Fatal(err)
	}
	foreignCtx := s.prepareDelegationContext(context.Background(), foreign)
	if _, _, err = s.ownedAgentTask(foreignCtx, task.ID); err == nil {
		t.Fatal("another conversation acquired task control")
	}
	if err = s.recordAgentTaskReview(ctx, "accepted", "Controller cannot attest to its own work", []int64{1}); err == nil {
		t.Fatal("controller self-approval was accepted")
	}
	if _, err = s.applyTaskControlWithCause(task, "pause", agent.AbortPausedByUser); err != nil {
		t.Fatal(err)
	}
	if err = s.continueAgentTask(ctx, task.ID, "Continue"); err == nil {
		t.Fatal("manual pause was silently revoked")
	}
	if !task.lifecycleSnapshot().Paused || task.lifecycleSnapshot().PauseReason != "paused_by_user" {
		t.Fatal("user pause changed")
	}
}

func TestManagedTaskCaptureFailureStaysBlocked(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	old := s.m.traffic
	s.m.traffic = nil
	row, err := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "capture-unavailable", Description: "Synthetic blocked task", Goal: "Retain capture", Scope: "127.0.0.1 synthetic fixture only", Acceptance: []string{"Captured request exists"}})
	s.m.traffic = old
	if err != nil {
		t.Fatal(err)
	}
	task := s.m.ResolveTask(strconv.FormatInt(row.TaskID, 10))
	if row.ReviewVerdict != "blocked" || !task.lifecycleSnapshot().Paused {
		t.Fatal("capture failure launched or accepted an unrecorded task")
	}
	if _, err = s.agentTaskResult(row, true); err != nil {
		t.Fatal(err)
	}
}

func TestManagedTaskReviewerTextCannotApprove(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	row, task := createSyntheticManagedTask(t, s, ctx, "worker")
	completeSyntheticManagedTask(t, s, row, task)
	if err := s.m.pg.SetAgentMaxTurns("review_assistant", 2); err != nil {
		t.Fatal(err)
	}
	provider := &taskReviewFixtureProvider{}
	s.chatAgent = agent.NewChatAgent(provider, "synthetic", s.m.dir, nil, 100000)
	s.chatAgent.SetNonStreaming(func() bool { return true })
	s.chatAgent.SetConversationHooks(s.delegationHooks)
	oldAugment, oldResolve, oldPrompt := agent.ToolAugment, agent.ToolResolve, agent.PromptOverride
	agent.ToolAugment, agent.ToolResolve, agent.PromptOverride = nil, nil, nil
	t.Cleanup(func() { agent.ToolAugment, agent.ToolResolve, agent.PromptOverride = oldAugment, oldResolve, oldPrompt })
	job, err := s.requestAgentTaskReview(ctx, task.ID, "native")
	if err != nil {
		t.Fatal(err)
	}
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		job, err = s.m.pg.AgentDelegation(job.ID)
		if err != nil {
			t.Fatal(err)
		}
		if job.State != "running" && job.State != "queued" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.State != "failed" || job.Error == "" || provider.calls.Load() < 2 {
		t.Fatalf("text-only reviewer must fail after a correction opportunity: state=%s error=%s calls=%d", job.State, job.Error, provider.calls.Load())
	}
	if _, err = s.readAgentResultTool(ctx, json.RawMessage(fmt.Sprintf(`{"delegation_id":%d}`, job.ID)), false); err != nil {
		t.Fatal(err)
	}
	row, _ = s.m.pg.AgentTaskRun(row.TaskID)
	result, err := s.agentTaskResult(row, true)
	if err != nil || result.IsError {
		t.Fatal("task snapshot failed")
	}
	row, _ = s.m.pg.AgentTaskRun(row.TaskID)
	if row.ReviewVerdict != "pending" || row.Collected || strings.Contains(result.Output, `"phase":"accepted"`) {
		t.Fatal("text-only completion was treated as accepted")
	}
	frame := ctx.Value(delegationContextKey{}).(*delegationContext)
	if blocked, err := s.managedTaskStopCheck(frame); err != nil || len(blocked) == 0 {
		t.Fatal("textual review bypassed closed-loop completion")
	}
}

func TestManagedTaskPrivateCaptureStatusAndTools(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	row, _ := createSyntheticManagedTask(t, s, ctx, "worker")
	if s.m.TrafficEnabled() {
		t.Fatal("fixture unexpectedly enabled global capture")
	}
	taskCtx := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: row.TaskID})
	output, err := s.captureStatusTool().Call(taskCtx, `{}`, scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var status map[string]any
	if json.Unmarshal([]byte(output), &status) != nil || status["ready"] != true || status["scope"] != "task" {
		t.Fatal("private task channel was reported as disabled")
	}
	old := agent.ToolAugment
	wireAgentAugment(s.m.pg, t.TempDir(), s.hostTools, s)
	t.Cleanup(func() { agent.ToolAugment = old })
	tools, _, cleanup := agent.ToolAugment(taskCtx, "worker")
	if cleanup != nil {
		defer cleanup()
	}
	names := map[string]bool{}
	for _, tool := range tools {
		names[tool.Spec().Name] = true
	}
	if !names["traffic_get"] || !names["traffic_search"] {
		t.Fatal("task recording lacked paged readback tools while global capture was off")
	}
}

func TestManagedTaskControllerDeletionPreservesTask(t *testing.T) {
	s, parent, ctx := managedTaskFixture(t)
	row, task := createSyntheticManagedTask(t, s, ctx, "pentest")
	if err := s.cancelConversation(parent.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.DeleteConversation(parent.ID); err != nil {
		t.Fatal(err)
	}
	kept, err := s.m.pg.AgentTaskRun(row.TaskID)
	if err != nil || kept == nil {
		t.Fatal("deleting the controller erased task execution metadata")
	}
	if kept.ConversationID != 0 || kept.ExecutionAgent != "pentest" || kept.ReviewVerdict != "blocked" || !task.lifecycleSnapshot().Paused {
		t.Fatal("controller deletion left an untracked running task or changed execution mode")
	}
	binding, err := s.m.traffic.CaptureBinding(kept.CaptureBindingID)
	if err != nil || binding.State == "active" {
		t.Fatal("deleted controller left its private capture listener running")
	}
	if s.m.ResolveTask(task.ID) == nil {
		t.Fatal("deleting chat deleted the actual task history")
	}
}
