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
	"xbai/scope"
)

func TestControllerWakesOnWorkerErrorAndIntentState(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	_, task := createSyntheticManagedTask(t, s, ctx, "worker")
	intent, err := task.Store.AddIntent(map[string]any{"summary": "local fixture"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	before, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		timer := time.NewTimer(75 * time.Millisecond)
		defer timer.Stop()
		<-timer.C
		_, e := task.Store.AppendActivity(db.Activity{NodeID: &intent, Worker: "worker-1", Kind: "tool_result", IsError: true, Summary: "Local synthetic tool failed"})
		done <- e
	}()
	after, changed, err := s.waitControllerUpdates(ctx, c.ID, []string{task.ID}, before.cursor(), 3*time.Second, false)
	if e := <-done; e != nil {
		t.Fatal(e)
	}
	if err != nil || !changed || after.Tasks[0].ErrorSeq <= before.Tasks[0].ErrorSeq || after.Tasks[0].Traffic != before.Tasks[0].Traffic {
		t.Fatal("worker error without new traffic did not wake controller", err)
	}
	if err = task.Store.SetIntentState(intent, "blocked"); err != nil {
		t.Fatal(err)
	}
	state, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil || state.Tasks[0].IntentRevision <= after.Tasks[0].IntentRevision {
		t.Fatal("intent state transition invisible", err)
	}
}

func TestControllerPayloadCursorDoesNotConsumeConcurrentMaterial(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	row, task := createSyntheticManagedTask(t, s, ctx, "worker")
	lower, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.m.pg.SaveResearchItem(ctx, row.TaskID, "feature", "arrived-during-read", 0, db.ResearchPayload{Title: "Concurrent local material", State: "open", Purpose: "Read fixture", NormalFlow: []string{"input -> consumer"}})
	if err != nil {
		t.Fatal(err)
	}
	result, err := s.agentTaskResultSince(row, false, lower)
	if err != nil || result.IsError {
		t.Fatal("task result unavailable", err)
	}
	var response struct {
		Watch struct {
			Cursor string `json:"cursor"`
		} `json:"watch"`
	}
	if json.Unmarshal([]byte(result.Output), &response) != nil || response.Watch.Cursor != lower.cursor() {
		t.Fatal("payload assembly advanced the watch cursor")
	}
	state, changed, err := s.waitControllerUpdates(ctx, c.ID, []string{task.ID}, response.Watch.Cursor, time.Second, false)
	if err != nil || !changed || state.Tasks[0].ResearchCount <= lower.Tasks[0].ResearchCount {
		t.Fatal("concurrent material treated as already observed", err)
	}
}

func TestControllerAnalysisRetriesAreIdempotentAndVersionAware(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	row, task := createSyntheticManagedTask(t, s, ctx, "worker")
	item, err := s.m.pg.SaveResearchItem(ctx, row.TaskID, "feature", "retry-source", 0, db.ResearchPayload{Title: "Retry fixture", State: "open", Purpose: "Read fixture", NormalFlow: []string{"input -> consumer"}})
	if err != nil {
		t.Fatal(err)
	}
	s.delegationOnce.Do(func() { s.delegationSlots = make(chan struct{}, 2) })
	s.delegationSlots <- struct{}{}
	s.delegationSlots <- struct{}{}
	args := map[string]any{"task_id": task.ID, "agent_key": "js_analyst", "instruction": "Read only supplied fixture", "record_ids": []int64{item.ID}, "request_key": "same-request"}
	call := func(value map[string]any) (db.AgentDelegation, error) {
		body, _ := json.Marshal(value)
		output, err := s.delegateTaskAnalysisTool().Call(ctx, string(body), scope.Scope{})
		var job db.AgentDelegation
		if err == nil {
			err = json.Unmarshal([]byte(output), &job)
		}
		return job, err
	}
	var wg sync.WaitGroup
	results := make(chan db.AgentDelegation, 2)
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); job, e := call(args); results <- job; errs <- e }()
	}
	wg.Wait()
	close(results)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var id int64
	for job := range results {
		if id != 0 && id != job.ID {
			t.Fatal("concurrent retry created a second child")
		}
		id = job.ID
	}
	jobs, err := s.m.pg.ListAgentDelegations(c.ID)
	if err != nil || len(jobs) != 1 {
		t.Fatal("duplicate request created multiple delegations", err)
	}
	args["instruction"] = "Different work with reused key"
	if _, err = call(args); err == nil {
		t.Fatal("conflicting explicit key accepted")
	}
	delete(args, "request_key")
	args["instruction"] = "Read only supplied fixture"
	first, err := call(args)
	if err != nil {
		t.Fatal(err)
	}
	retry, err := call(args)
	if err != nil || first.ID != retry.ID {
		t.Fatal("default analysis replay protection failed", err)
	}
	item.Payload.Purpose = "Updated fixture purpose"
	if _, err = s.m.pg.SaveResearchItem(ctx, row.TaskID, item.Kind, item.Key, item.Version, item.Payload); err != nil {
		t.Fatal(err)
	}
	updated, err := call(args)
	if err != nil || updated.ID == first.ID {
		t.Fatal("new source version could not be analyzed", err)
	}
}

func TestControllerFeedbackHasDeliveryAcknowledgementAndExitReceipt(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	row, task := createSyntheticManagedTask(t, s, ctx, "worker")
	intent, err := task.Store.AddIntent(map[string]any{"summary": "receipt fixture"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	_, cancel := context.WithCancelCause(ctx)
	s.engine.registerWork(intent, cancel)
	defer func() { _, finish := s.engine.detachWork(intent); finish(nil) }()
	queue := func(key string) (int64, error) {
		body, _ := json.Marshal(map[string]any{"task_id": task.ID, "intent_id": intent, "request_key": key, "message": "Use supplied local material"})
		output, e := s.steerAgentTaskTool().Call(ctx, string(body), scope.Scope{})
		var value struct {
			ID int64 `json:"feedback_id"`
		}
		if e == nil {
			e = json.Unmarshal([]byte(output), &value)
		}
		return value.ID, e
	}
	id, err := queue("receipt-one")
	if err != nil {
		t.Fatal(err)
	}
	same, err := queue("receipt-one")
	if err != nil || same != id {
		t.Fatal("feedback retry duplicated delivery", err)
	}
	hooks := steerHooks{drain: func() (string, bool) { return s.engine.drainSteer(intent) }}
	blocked, message, _ := hooks.PreToolUse(ctx, "fixture-tool", nil)
	if !blocked || !strings.Contains(message, "ack_agent_task_feedback") {
		t.Fatal("worker tool did not receive pending feedback")
	}
	receipts, err := s.m.pg.TaskFeedbackList(ctx, row.TaskID)
	if err != nil || receipts[0].State != "delivered" {
		t.Fatal("delivery was falsely treated as acknowledgement", err)
	}
	body, _ := json.Marshal(map[string]any{"feedback_id": id, "outcome": "accepted", "note": "I will use the supplied evidence; work is still pending"})
	if _, err = s.acknowledgeTaskFeedbackTool().Call(ctx, string(body), scope.Scope{}); err == nil {
		t.Fatal("unbound controller forged worker acknowledgement")
	}
	workerCtx := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: row.TaskID, IntentID: intent})
	if _, err = s.acknowledgeTaskFeedbackTool().Call(workerCtx, string(body), scope.Scope{}); err != nil {
		t.Fatal(err)
	}
	if blocked, _, _ = hooks.PreToolUse(ctx, "fixture-tool", nil); blocked {
		t.Fatal("acknowledged feedback kept blocking worker tools")
	}
	receipts, _ = s.m.pg.TaskFeedbackList(ctx, row.TaskID)
	if receipts[0].State != "acknowledged" || receipts[0].Outcome != "accepted" {
		t.Fatal("worker acknowledgement missing")
	}
	second, err := queue("receipt-two")
	if err != nil {
		t.Fatal(err)
	}
	if prevent, blocking, _ := hooks.Stop(ctx, nil); prevent || len(blocking) == 0 {
		t.Fatal("worker could finish without observing pending feedback")
	}
	_, complete := s.engine.detachWork(intent)
	complete(nil)
	receipts, _ = s.m.pg.TaskFeedbackList(ctx, row.TaskID)
	if receipts[0].ID != second || receipts[0].State != "unconsumed" {
		t.Fatal("worker exit silently dropped pending feedback")
	}
	if replay, err := queue("receipt-two"); err != nil || replay != second {
		t.Fatal("closed feedback receipt could not be replayed", err)
	}
	_, cancel = context.WithCancelCause(ctx)
	s.engine.registerWork(intent, cancel)
	if _, err = queue("receipt-three"); err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.RecoverTaskFeedback(); err != nil {
		t.Fatal(err)
	}
	receipts, _ = s.m.pg.TaskFeedbackList(ctx, row.TaskID)
	if receipts[0].State != "interrupted" {
		t.Fatal("restart falsely preserved feedback delivery")
	}
	view, err := s.agentTaskResult(row, false)
	if err != nil || view.IsError || !strings.Contains(view.Output, "feedback_receipts") {
		t.Fatal("controller cannot read durable feedback receipts", err)
	}
	if _, err = s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID}); err != nil {
		t.Fatal(err)
	}
}

func TestControllerDelegationConcurrencyFairnessAndCancellation(t *testing.T) {
	g := &delegationGate{limits: coordinationLimits{Global: 2, PerController: 1}, owners: map[int64]int{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	first, err := g.acquire(ctx, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer first()
	queuedCtx, stop := context.WithCancel(ctx)
	waited := make(chan error, 1)
	go func() {
		release, e := g.acquire(queuedCtx, 1)
		if release != nil {
			release()
		}
		waited <- e
	}()
	second, err := g.acquire(ctx, 2)
	if err != nil {
		t.Fatal("second controller blocked behind first owner", err)
	}
	second()
	stop()
	select {
	case err := <-waited:
		if err == nil {
			t.Fatal("cancelled waiter unexpectedly ran")
		}
	case <-time.After(time.Second):
		t.Fatal("cancelled waiter did not exit")
	}
	g.mu.Lock()
	active, queued := g.active, len(g.queue)
	g.mu.Unlock()
	if active != 1 || queued != 0 {
		t.Fatalf("slot leak: active=%d queued=%d", active, queued)
	}
}

func TestControllerCoordinationSettingsValidationAndPersistence(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	request := httptest.NewRequest(http.MethodPut, "/", strings.NewReader(`{"global_limit":6,"per_controller_limit":3}`))
	response := httptest.NewRecorder()
	s.putCoordinationSettings(response, request)
	if response.Code != 200 {
		t.Fatal("valid coordination settings rejected", response.Code)
	}
	value, exists, err := s.m.pg.GetSetting("agent.coordination.v1")
	if err != nil || !exists || !strings.Contains(value, "6") {
		t.Fatal("coordination limits not persisted", err)
	}
	for _, body := range []string{`{"global_limit":0,"per_controller_limit":1}`, `{"global_limit":2,"per_controller_limit":3}`} {
		request = httptest.NewRequest(http.MethodPut, "/", strings.NewReader(body))
		response = httptest.NewRecorder()
		s.putCoordinationSettings(response, request)
		if response.Code != 400 {
			t.Fatal("invalid concurrency accepted")
		}
	}
	t.Log(fmt.Sprint("coordinator limits stored and validated"))
}

func TestControllerOrdinaryDelegationRetrySurvivesNewTurn(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	if existing, _ := s.m.pg.GetAgentByKey("execution_assistant"); existing == nil {
		if _, err := s.m.pg.CreateAgent("execution_assistant", "Local execution fixture", ""); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.m.pg.SetAgentDelegatable("execution_assistant", true); err != nil {
		t.Fatal(err)
	}
	s.delegationOnce.Do(func() { s.delegationSlots = make(chan struct{}, 2) })
	s.delegationSlots <- struct{}{}
	s.delegationSlots <- struct{}{}
	args, _ := json.Marshal(map[string]any{"agent_key": "execution_assistant", "request_key": "ordinary-stable-request", "instruction": "Summarize the supplied local fixture; no network"})
	call := func(ctx context.Context) int64 {
		t.Helper()
		for _, tool := range s.delegationTools() {
			if tool.Spec().Name == "delegate_agent" {
				output, err := tool.Call(ctx, string(args), scope.Scope{})
				if err != nil {
					t.Fatal(err)
				}
				var job db.AgentDelegation
				if json.Unmarshal([]byte(output), &job) != nil {
					t.Fatal("invalid delegation response")
				}
				return job.ID
			}
		}
		t.Fatal("delegate_agent missing")
		return 0
	}
	first := call(ctx)
	second := call(s.prepareDelegationContext(ctx, c))
	if first != second {
		t.Fatal("retry in a new turn duplicated the ordinary child")
	}
}

func TestControllerRetryParameterUpgradePreservesToolEdits(t *testing.T) {
	s, _, _ := managedTaskFixture(t)
	if _, err := s.m.pg.Exec(`UPDATE tools SET description='User edited description',schema=jsonb_set(schema #- '{properties,request_key}','{properties,instruction,description}','"User instruction text"'::jsonb) WHERE key='delegate_agent'`); err != nil {
		t.Fatal(err)
	}
	if err := s.seedManagedTaskTools(); err != nil {
		t.Fatal(err)
	}
	tool, err := s.m.pg.GetTool("delegate_agent")
	if err != nil || tool.Description != "User edited description" || !strings.Contains(string(tool.Schema), "request_key") || !strings.Contains(string(tool.Schema), "User instruction text") {
		t.Fatal("optional retry parameter upgrade reset existing tool edits", err)
	}
}
