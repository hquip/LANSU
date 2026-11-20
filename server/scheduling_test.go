package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"lansu/agent"
	"lansu/db"
)

func TestScheduledIntentDependenciesBlockClaimUntilVerifiedCompletion(t *testing.T) {
	s, _, row, task, _, ctx, _ := executorAnalysisFixture(t)
	parent, err := task.Store.AddIntent(map[string]any{"summary": "Read saved local fixture", "work_key": "local-read"}, 5, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	child, err := task.Store.AddIntent(map[string]any{"summary": "Summarize that saved fixture", "work_key": "local-summarize", "depends_on": []int64{parent}}, 5, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	counts, err := task.Store.IntentScheduling(ctx)
	if err != nil || counts.Ready != 1 || counts.Waiting != 1 {
		t.Fatal("dependency work counted as ready", counts, err)
	}
	for _, state := range []string{"open", "running", "blocked", "exhausted", "stopped", "deleted"} {
		_ = task.Store.SetIntentState(parent, state)
		if ok, e := task.Store.ClaimIntent(child, "work#2"); e != nil || ok {
			t.Fatal("unmet prerequisite permitted execution", state, e)
		}
	}
	_ = task.Store.SetIntentState(parent, "done")
	_, err = s.m.pg.Exec(`UPDATE exploration_nodes SET payload=payload||'{"investigation":{"progress":{"status":"continue","validated":false}}}'::jsonb WHERE id=$1`, parent)
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := task.Store.ClaimIntent(child, "work#2"); err != nil || ok {
		t.Fatal("done with incomplete progress satisfied dependency", err)
	}
	_, _ = s.m.pg.Exec(`UPDATE exploration_nodes SET payload=payload||'{"investigation":{"progress":{"status":"complete","validated":true}}}'::jsonb WHERE id=$1`, parent)
	frontier, err := task.Store.Frontier(20)
	if err != nil || len(frontier) != 1 || frontier[0].ID != child {
		t.Fatal("verified completion did not release only its child", err)
	}
	if ok, err := task.Store.ClaimIntent(child, "work#2"); err != nil || !ok {
		t.Fatal("ready child could not be claimed", err)
	}
	_ = task.Store.SetIntentState(child, "open")
	_, _ = s.m.pg.Exec(`DELETE FROM exploration_nodes WHERE id=$1`, parent)
	if ok, err := task.Store.ClaimIntent(child, "work#2"); err != nil || ok {
		t.Fatal("deleted prerequisite unlocked downstream work", err)
	}
	view, err := s.taskExecutionSnapshot(ctx, row, task)
	if err != nil || view.Pending != 0 || view.WaitingDependencies != 1 {
		t.Fatal("UI lost waiting dependency", view, err)
	}
	if _, err = task.Store.AddIntent(map[string]any{"summary": "Invalid dependency", "depends_on": nil}, 1, nil, "fixture"); err == nil {
		t.Fatal("null dependency set accepted")
	}
}

func TestScheduledIntentStableWorkKeySerializesDuplicatesAndRejectsForeignDependencies(t *testing.T) {
	s, _, _, task, _, _, _ := executorAnalysisFixture(t)
	const callers = 6
	ids := make(chan int64, callers)
	errors := make(chan error, callers)
	var wg sync.WaitGroup
	for i := 0; i < callers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			id, err := task.Store.AddIntent(map[string]any{"summary": "Independent local work", "work_key": "one-local-work"}, 5, nil, "fixture")
			ids <- id
			errors <- err
		}()
	}
	wg.Wait()
	close(ids)
	close(errors)
	for err := range errors {
		if err != nil {
			t.Fatal(err)
		}
	}
	var original int64
	for id := range ids {
		if original == 0 {
			original = id
		}
		if id != original {
			t.Fatal("duplicate work was scheduled twice")
		}
	}
	if _, err := task.Store.AddIntent(map[string]any{"summary": "Changed local work", "work_key": "one-local-work"}, 5, nil, "fixture"); err == nil {
		t.Fatal("same work key accepted different work")
	}
	foreign, err := s.m.CreateTaskWithOptions("Other owned local task", "No requests", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	parent, err := foreign.Store.AddIntent(map[string]any{"summary": "Foreign local work"}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = task.Store.AddIntent(map[string]any{"summary": "Wrong task dependency", "depends_on": []int64{parent}}, 1, nil, "fixture"); err == nil {
		t.Fatal("foreign task dependency accepted")
	}
}

func sharedAnalysisContexts(t *testing.T) (*Server, *db.Conversation, *db.AgentTaskRun, *Task, []context.Context, []int64, db.ResearchItem) {
	t.Helper()
	s, c, row, task, intent, ctx, item := executorAnalysisFixture(t)
	contexts := []context.Context{ctx}
	intents := []int64{intent}
	for i := 0; i < 2; i++ {
		id, err := task.Store.AddIntent(map[string]any{"summary": fmt.Sprintf("Independent local recipient %d", i)}, 5, nil, "fixture")
		if err != nil {
			t.Fatal(err)
		}
		_ = task.Store.SetIntentState(id, "running")
		_, cancel := context.WithCancelCause(s.ctx)
		s.engine.registerWork(id, cancel)
		t.Cleanup(func() { _, done := s.engine.detachWork(id); done(nil) })
		intents = append(intents, id)
		contexts = append(contexts, agent.WithRunInfo(ctx, agent.RunInfo{TaskID: row.TaskID, ExplorationID: task.ExpID, IntentID: id}))
	}
	return s, c, row, task, contexts, intents, item
}

func TestSharedAnalysisOneRunDeliversToEachOwnedIntentWithIndependentReceipts(t *testing.T) {
	s, c, row, task, contexts, intents, item := sharedAnalysisContexts(t)
	jobs := make(chan db.AgentDelegation, 3)
	errs := make(chan error, 3)
	var wg sync.WaitGroup
	for i, ctx := range contexts {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": "component_analyst", "instruction": "Explain the saved local calculation only", "record_ids": []int64{item.ID}, "request_key": fmt.Sprintf("owned-analysis-%d", i)})
			var job db.AgentDelegation
			if err == nil {
				err = json.Unmarshal([]byte(out), &job)
			}
			jobs <- job
			errs <- err
		}()
	}
	wg.Wait()
	close(jobs)
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	var job db.AgentDelegation
	for result := range jobs {
		if job.ID == 0 {
			job = result
		}
		if job.ID != result.ID {
			t.Fatal("equivalent material analysis ran more than once")
		}
	}
	all, err := s.m.pg.ListAgentDelegations(c.ID)
	if err != nil || len(all) != 1 {
		t.Fatal("duplicate child conversation created", err, len(all))
	}
	dir := filepath.Join(s.m.dir, "sessions", s.convBusyKey(c.ID), "delegations", fmt.Sprint(job.ID))
	_ = os.MkdirAll(dir, 0700)
	for _, name := range job.OutputFiles {
		if err = os.WriteFile(filepath.Join(dir, name), []byte(`{"summary":"Actual saved shared output"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.m.pg.FinishAgentDelegation(job.ID, "completed", "Local shared analysis complete", "", nil); err != nil {
		t.Fatal(err)
	}
	s.notifyExecutorAnalysis(&job, "completed")
	for i, ctx := range contexts {
		pending, e := s.engine.pendingExecutorAnalysis(row.TaskID, intents[i])
		if e != nil || pending == "" {
			t.Fatal("unread recipient was not tracked", e)
		}
		if _, err = executorTool(t, s, "get_task_analysis_result", ctx, map[string]any{"delegation_id": job.ID}); err != nil {
			t.Fatal(err)
		}
		for _, name := range job.OutputFiles {
			body, e := os.ReadFile(filepath.Join(s.m.dir, "tasks", task.ID, fmt.Sprintf("i%d", intents[i]), "analysis-results", fmt.Sprint(job.ID), name))
			if e != nil || len(body) == 0 {
				t.Fatal("recipient did not receive its own files", e)
			}
		}
		if pending, e = s.engine.pendingExecutorAnalysis(row.TaskID, intents[i]); e != nil || pending != "" {
			t.Fatal("recipient stayed blocked after collecting", e)
		}
		receipts, e := s.m.pg.AnalysisReceipts(ctx, job.ID)
		if e != nil || len(receipts) != 3 {
			t.Fatal("recipient index missing", e)
		}
		collected := 0
		for _, r := range receipts {
			if r.Collected {
				collected++
			}
		}
		if collected != i+1 {
			t.Fatal("one reader acknowledged another reader's output", collected)
		}
		stored, _ := s.m.pg.AgentDelegation(job.ID)
		if stored.Delivered {
			t.Fatal("executor read falsely collected Auto receipt")
		}
	}
	ownerCtx := s.prepareDelegationContext(s.ctx, c)
	body, _ := json.Marshal(map[string]any{"delegation_id": job.ID})
	result, e := s.readAgentResultTool(ownerCtx, body, false)
	if e != nil || result.IsError {
		t.Fatal("Auto could not independently collect shared analysis", e)
	}
}

func TestSharedAnalysisRespectsMaterialVersionRequirementsTaskAndRequestIdentity(t *testing.T) {
	s, _, row, task, contexts, intents, item := sharedAnalysisContexts(t)
	request := func(ctx context.Context, key, instruction string) db.AgentDelegation {
		t.Helper()
		out, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": "component_analyst", "instruction": instruction, "record_ids": []int64{item.ID}, "request_key": key})
		if err != nil {
			t.Fatal(err)
		}
		var job db.AgentDelegation
		if json.Unmarshal([]byte(out), &job) != nil {
			t.Fatal("invalid shared result")
		}
		return job
	}
	first := request(contexts[0], "first", "Check supplied local flow")
	shared := request(contexts[1], "second", "Check supplied local flow")
	if shared.ID != first.ID {
		t.Fatal("same snapshot was not shared")
	}
	if _, err := executorTool(t, s, "get_task_analysis_result", contexts[2], map[string]any{"delegation_id": first.ID}); err == nil {
		t.Fatal("unsubscribed intent acquired foreign intent output")
	}
	if changed := request(contexts[1], "different", "Check a different consumer boundary"); changed.ID == first.ID {
		t.Fatal("different analysis requirements were merged")
	}
	if _, err := executorTool(t, s, "request_task_analysis", contexts[1], map[string]any{"agent_key": "component_analyst", "instruction": "Changed body under same alias", "record_ids": []int64{item.ID}, "request_key": "second"}); err == nil {
		t.Fatal("shared request alias lost replay conflict checks")
	}
	_, err := s.m.pg.SaveResearchItem(contexts[0], row.TaskID, "feature", item.Key, item.Version, db.ResearchPayload{Title: "Updated local flow", State: "open", Purpose: "Changed local consumer", NormalFlow: []string{"local input -> changed consumer"}})
	if err != nil {
		t.Fatal(err)
	}
	if next := request(contexts[0], "new-version", "Check supplied local flow"); next.ID == first.ID {
		t.Fatal("new material version reused an old result")
	}
	_ = task.Store.SetIntentState(intents[1], "paused")
	if _, err = executorTool(t, s, "get_task_analysis_result", contexts[1], map[string]any{"delegation_id": first.ID}); err == nil {
		t.Fatal("paused recipient continued execution")
	}
}

func TestControllerCompletionActionsAdvanceOnlyAfterActualReceipts(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	row, task := createSyntheticManagedTask(t, s, ctx, "pentest")
	_ = s.m.SetTaskStatus(task.ID, "done")
	snapshot := controllerUpdateSnapshot{Tasks: []controllerTaskSignal{{TaskID: task.ID, Status: "done"}}}
	actions := s.controllerCompletionActions(ctx, snapshot)
	if len(actions) != 1 || actions[0]["tool"] != "request_agent_task_review" {
		t.Fatal("ready independent review was left waiting", actions)
	}
	snapshot.Tasks[0].Paused = true
	if len(s.controllerCompletionActions(ctx, snapshot)) != 0 {
		t.Fatal("paused task got unsolicited completion action")
	}
	snapshot.Tasks[0].Paused = false
	snapshot.Delegations = []controllerDelegationSignal{{ID: 900, State: "completed", AutoCollected: false}}
	if len(s.controllerCompletionActions(ctx, snapshot)) != 0 {
		t.Fatal("completion action bypassed unread analysis")
	}
	snapshot.Delegations = nil
	_, frame, _ := s.delegationCaller(ctx)
	job, err := s.m.pg.CreateAgentDelegation(ctx, c.ID, c.ID, frame.RunID, 1, "review_assistant", "native", "Read only owned local fixture", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = s.m.pg.Exec(`UPDATE agent_task_runs SET review_delegation_id=$2,review_verdict='accepted' WHERE task_id=$1`, row.TaskID, job.ID)
	if len(s.controllerCompletionActions(ctx, snapshot)) != 0 {
		t.Fatal("in-flight reviewer draft was treated as final")
	}
	_ = s.m.pg.FinishAgentDelegation(job.ID, "completed", "Fixture review complete", "", nil)
	if len(s.controllerCompletionActions(ctx, snapshot)) != 0 {
		t.Fatal("uncollected review was treated as final")
	}
	_ = s.m.pg.DeliverAgentDelegation(job.ID)
	actions = s.controllerCompletionActions(ctx, snapshot)
	if len(actions) != 1 || actions[0]["tool"] != "get_agent_task" {
		t.Fatal("completed review did not prompt final collection", actions)
	}
}

func TestWorkflowPlannerCannotDuplicateControllerReportOrAcceptanceCriteria(t *testing.T) {
	s, _, row, task, _, ctx, _ := executorAnalysisFixture(t)
	if _, err := s.m.pg.Exec(`UPDATE agent_task_runs SET workflow_enabled=true WHERE task_id=$1`, row.TaskID); err != nil {
		t.Fatal(err)
	}
	for _, criterion := range []string{"update_finding_report返回保存成功", "export_finding_docx生成报告", "本任务phase=accepted且已独立任务验收"} {
		if _, err := task.Store.AddIntent(map[string]any{"summary": "Duplicate controller-owned work", "completion_criteria": []string{criterion}}, 5, nil, "planner"); err == nil {
			t.Fatal("controller stage escaped into execution frontier", criterion)
		}
	}
	if _, err := task.Store.AddIntent(map[string]any{"summary": "Analyze saved code only; report export is handled elsewhere", "completion_criteria": []string{"Actual saved input flow is summarized with source references"}}, 5, nil, "planner"); err != nil {
		t.Fatal("legitimate executor work was blocked", err)
	}
	context, err := task.Store.WorkflowExecutionContext(ctx)
	if err != nil || context == nil || context["owner"] != "controller" {
		t.Fatal("planner lost explicit business-stage ownership", context, err)
	}
}

func TestSharedAnalysisExplicitFreshRoundIsIdempotentAndBecomesReusable(t *testing.T) {
	s, _, _, _, contexts, _, item := sharedAnalysisContexts(t)
	call := func(ctx context.Context, key string, fresh bool) db.AgentDelegation {
		t.Helper()
		out, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": "component_analyst", "instruction": "Analyze one saved local flow", "record_ids": []int64{item.ID}, "request_key": key, "new_round": fresh})
		if err != nil {
			t.Fatal(err)
		}
		var job db.AgentDelegation
		_ = json.Unmarshal([]byte(out), &job)
		return job
	}
	first := call(contexts[0], "original", false)
	fresh := call(contexts[0], "explicit-fresh", true)
	if fresh.ID == first.ID {
		t.Fatal("explicit new round was silently replaced by old output")
	}
	if retry := call(contexts[0], "explicit-fresh", true); retry.ID != fresh.ID {
		t.Fatal("fresh-round retry duplicated child work")
	}
	if shared := call(contexts[1], "use-latest", false); shared.ID != fresh.ID {
		t.Fatal("new recipients reused a superseded work package")
	}
	if _, err := executorTool(t, s, "request_task_analysis", contexts[2], map[string]any{"agent_key": "component_analyst", "instruction": "Analyze one saved local flow", "record_ids": []int64{item.ID}, "new_round": true}); err == nil {
		t.Fatal("fresh round without replay key was accepted")
	}
}
