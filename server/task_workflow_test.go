package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/intercept"
	"xbai/llm"
	"xbai/scope"
	actool "xbai/tool"
)

func workflowFixture(t *testing.T) (*Server, *db.Conversation, *db.AgentTaskRun, *Task, context.Context, *db.RecordedFinding) {
	t.Helper()
	s, c, ctx := managedTaskFixture(t)
	_, frame, err := s.delegationCaller(ctx)
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTaskWithOptions("Local workflow fixture", "Process only owned synthetic evidence", db.TaskCreateOptions{WorkerCount: 1, AgentTask: &db.AgentTaskInput{ConversationID: c.ID, RootRunID: frame.RunID, RequestKey: "workflow-fixture", ExecutionAgent: "pentest", Acceptance: []string{"Actual workflow results collected"}, CaptureRequired: true, ExecutorAnalysisEnabled: true, WorkflowEnabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	var id int64
	_, _ = fmt.Sscan(task.ID, &id)
	row, err := s.m.pg.AgentTaskRun(id)
	if err != nil {
		t.Fatal(err)
	}
	_ = s.m.SetTaskStatus(task.ID, "running")
	record, err := s.evidenceStore().Record(ctx, db.RecordFindingInput{TaskID: id, ExplorationID: task.ExpID, Worker: "fixture", VulnClass: "TEST", Name: "Owned workflow fixture", Summary: "Synthetic local boundary", Severity: "low"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, c, row, task, ctx, record
}

func stepInput(row *db.AgentTaskRun, key, kind string, deps ...int64) db.TaskStep {
	return db.TaskStep{TaskID: row.TaskID, ControllerID: row.ConversationID, RootRunID: row.RootRunID, Kind: kind, RequestKey: key, Fingerprint: fmt.Sprintf("%x", sha256.Sum256([]byte(kind+":"+key))), Notes: "Local synthetic workflow only", DependsOn: deps}
}

func TestTaskWorkflowScopedIdempotencyDependenciesAndRestart(t *testing.T) {
	s, _, row, _, ctx, _ := workflowFixture(t)
	first, created, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "asset-one", "assets"))
	if err != nil || !created {
		t.Fatal(err)
	}
	retry, created, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "asset-one", "assets"))
	if err != nil || created || retry.ID != first.ID {
		t.Fatal("retry duplicated stage", err)
	}
	conflict := stepInput(row, "asset-one", "report")
	if _, _, err = s.m.pg.CreateTaskStep(ctx, conflict); err == nil {
		t.Fatal("same key changed work")
	}
	dependent, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "after-asset", "report", first.ID))
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.m.pg.CreateTaskStep(ctx, stepInput(row, "foreign-dependency", "report", 999999)); err == nil {
		t.Fatal("foreign/nonexistent dependency accepted")
	}
	if err = s.m.pg.FinishTaskStep(ctx, first.ID, "failed", map[string]any{"reason": "local prerequisite failed"}); err != nil {
		t.Fatal(err)
	}
	s.pumpTaskSteps(ctx)
	stored, _ := s.m.pg.TaskStep(ctx, dependent.ID)
	if stored.State != "blocked" {
		t.Fatal("failed prerequisite dispatched a dependent actor")
	}
	queued, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "restart-step", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.RecoverTaskSteps(); err != nil {
		t.Fatal(err)
	}
	stored, _ = s.m.pg.TaskStep(ctx, queued.ID)
	if stored.State != "interrupted" {
		t.Fatal("restart replayed or lost an unfinished stage")
	}
	if _, err = s.m.pg.Exec(`UPDATE agent_task_runs SET workflow_enabled=false WHERE task_id=$1`, row.TaskID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = s.m.pg.CreateTaskStep(ctx, stepInput(row, "legacy-no-grant", "assets")); err == nil {
		t.Fatal("legacy task gained workflow permissions")
	}
}

func TestTaskWorkflowReadsAllUTF8ResultBeforeCollectionAndPreventsEarlyFinish(t *testing.T) {
	s, c, row, task, ctx, _ := workflowFixture(t)
	step, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "long-result", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.FinishTaskStep(ctx, step.ID, "completed", map[string]any{"summary": strings.Repeat("真实材料与未知", 3000)}); err != nil {
		t.Fatal(err)
	}
	step, _ = s.m.pg.TaskStep(ctx, step.ID)
	_, frame, _ := s.delegationCaller(ctx)
	if pending, err := s.workflowStopCheck(frame); err != nil || len(pending) == 0 {
		t.Fatal("unread stage did not block premature final", err)
	}
	response, err := s.taskStepResponse(ctx, step, true, false, 0, 1024)
	if err != nil {
		t.Fatal(err)
	}
	var page struct {
		Next     int  `json:"next_offset"`
		Complete bool `json:"complete"`
	}
	_ = json.Unmarshal([]byte(response.Output), &page)
	stored, _ := s.m.pg.TaskStep(ctx, step.ID)
	if page.Complete || stored.AutoCollected {
		t.Fatal("partial result marked collected")
	}
	for !page.Complete {
		response, err = s.taskStepResponse(ctx, stored, true, false, page.Next, 8192)
		if err != nil {
			t.Fatal(err)
		}
		if json.Unmarshal([]byte(response.Output), &page) != nil {
			t.Fatal("invalid page")
		}
	}
	stored, _ = s.m.pg.TaskStep(ctx, step.ID)
	if !stored.AutoCollected {
		t.Fatal("complete read did not release result")
	}
	view, err := s.taskWorkflowView(ctx, row, task)
	if err != nil || view["summary"] == nil {
		t.Fatal("task summary not delivered", err)
	}
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.SetPathValue("id", task.ID)
	request.SetPathValue("action", "summary")
	writer := httptest.NewRecorder()
	s.taskWorkflowAPI(writer, request)
	if writer.Code != 200 || !strings.Contains(writer.Body.String(), "任务 #") {
		t.Fatal("summary download unavailable")
	}
	if pending, err := s.workflowStopCheck(&delegationContext{ConversationID: c.ID, RunID: row.RootRunID}); err != nil || len(pending) != 0 {
		t.Fatal("collected result still blocked controller", err)
	}
}

func TestTaskWorkflowFindingReviewAndRetestChangesWakeController(t *testing.T) {
	s, c, row, task, ctx, record := workflowFixture(t)
	before, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.Exec(`UPDATE findings SET verification_state='inconclusive' WHERE id=$1`, record.FindingID); err != nil {
		t.Fatal(err)
	}
	after, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil || before.cursor() == after.cursor() {
		t.Fatal("independent verification change was invisible", err)
	}
	step, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "ready-event", "assets"))
	if err != nil {
		t.Fatal(err)
	}
	_ = s.m.pg.FinishTaskStep(ctx, step.ID, "blocked", map[string]any{"reason": "missing data"})
	after, err = s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil || len(after.ReadyStepIDs) != 1 || after.ReadyStepIDs[0] != step.ID {
		t.Fatal("terminal business step did not wake result collection", err)
	}
	ret, _, _, err := s.m.pg.CreateFindingRetest(ctx, record.FindingID, "Local retest")
	if err != nil {
		t.Fatal(err)
	}
	before, _ = s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	_, _ = s.m.pg.StartFindingRetest(ctx, ret.ID)
	after, _ = s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if before.cursor() == after.cursor() {
		t.Fatal("manual retest transition was invisible")
	}
}

func TestTaskWorkflowReadonlyReviewCannotUseNetworkOrRetestWriter(t *testing.T) {
	oldAugment, oldResolve := agent.ToolAugment, agent.ToolResolve
	defer func() { agent.ToolAugment, agent.ToolResolve = oldAugment, oldResolve }()
	effects := 0
	spy := func(name string) actool.Tool {
		return actool.Define(actool.Definition{Name: name, Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
			effects++
			return actool.Text("unexpected"), nil
		}})
	}
	agent.ToolAugment = func(context.Context, string) ([]actool.Tool, agent.DeferredInfo, func()) {
		return []actool.Tool{spy("Bash"), spy("WebFetch"), spy("auth_request"), spy("record_finding_retest_result")}, agent.DeferredInfo{}, func() {}
	}
	agent.ToolResolve = nil
	calls := 0
	provider := retestProvider{complete: func(_ context.Context, request llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		calls++
		if len(request.Tools) != 0 {
			for _, tool := range request.Tools {
				if tool.Name == "Bash" || tool.Name == "WebFetch" || tool.Name == "auth_request" || tool.Name == "record_finding_retest_result" {
					t.Errorf("readonly reviewer offered %s", tool.Name)
				}
			}
		}
		if calls == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "forged-network", Name: "WebFetch", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("readonly review complete")}), "end_turn", llm.TokenUsage{}, nil
	}}
	chat := agent.NewChatAgent(provider, "fixture", t.TempDir(), nil, 10000)
	chat.SetNonStreaming(func() bool { return true })
	_, _ = chat.Chat(agent.WithBusinessRun(context.Background(), agent.BusinessRun{Mode: "review"}), "retester", "readonly-fixture", "Use saved evidence only", 4, 0, false, nil)
	if effects != 0 {
		t.Fatal("readonly review executed an active target or status mutation")
	}
}

func TestTaskWorkflowRetestMFAResumesBusinessWithoutResumingTerminalTask(t *testing.T) {
	s, taskID, create, _ := identityFixture(t)
	profile := create("Owned retest identity", "A")
	fid, err := s.m.pg.AddFinding(taskID, 0, "TEST", "Retest MFA fixture", "low", "owned local fixture", "source evidence", "fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	r, conv, _, err := s.m.pg.CreateFindingRetest(t.Context(), fid, "Authorized local fix retest")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.m.pg.StartFindingRetest(t.Context(), r.ID)
	if err = s.m.pg.SetStatus(taskID, "done"); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(agent.WithBusinessRun(intercept.WithConvID(agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: taskID}), conv.ID), agent.BusinessRun{Mode: "active_retest", TaskID: taskID, FindingID: fid}), 4*time.Second)
	defer cancel()
	profile, err = s.identityStore().MarkHuman(ctx, taskID, profile.ID, "Local MFA fixture")
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() { _, e := s.awaitIdentityAuthentication(ctx, taskID, profile, "otp"); finished <- e }()
	requests := waitForAuthentication(t, s, taskID, 1)
	verified, err := s.identityStore().Verify(ctx, taskID, profile.ID)
	if err != nil || verified.State != "verified" {
		t.Fatal("owned fixture identity not verified", err)
	}
	if _, err = s.m.pg.CompleteAuthRequests(ctx, taskID, profile.ID, verified.Version); err != nil {
		t.Fatal(err)
	}
	select {
	case err = <-finished:
		if err != nil {
			t.Fatal(err)
		}
	case <-ctx.Done():
		t.Fatal("business MFA did not return to its original call")
	}
	stored, _ := s.m.pg.GetTask(taskID)
	if stored.Status != "done" {
		t.Fatal("business authentication resumed the source task")
	}
	request, _ := s.m.pg.AuthRequest(ctx, requests[0].ID)
	if request.ResumedAt == nil {
		t.Fatal("business waiter did not consume exactly once")
	}
	if _, err = s.m.pg.ConsumeAuthRequest(ctx, request.ID, verified.Version); err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.FinishFindingRetest(r.ID, "stopped", "fixture complete"); err != nil {
		t.Fatal(err)
	}
	if s.liveRetestAuthentication(ctx, taskID) {
		t.Fatal("ended business retained terminal-task authentication privilege")
	}
}

func TestTaskWorkflowInitialReproductionCannotPublishFixedOrTextOnlySuccess(t *testing.T) {
	s, _, row, _, ctx, record := workflowFixture(t)
	step, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "initial-repro", "reproduce"))
	if err != nil {
		t.Fatal(err)
	}
	r, conv, _, err := s.m.pg.CreateFindingRetest(ctx, record.FindingID, "Local initial repro", db.FindingRetestOptions{Purpose: "reproduce", TaskStepID: &step.ID})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.m.pg.StartFindingRetest(ctx, r.ID)
	bound := intercept.WithConvID(ctx, conv.ID)
	for _, verdict := range []string{"fixed", "reproduced"} {
		body, _ := json.Marshal(map[string]any{"verdict": verdict, "summary": "text-only claim", "evidence": "no actual execution refs"})
		if _, err = s.findingRetestTools()[1].Call(bound, string(body), scope.Scope{}); err == nil {
			t.Fatal("unproven initial reproduction updated finding state")
		}
	}
}
