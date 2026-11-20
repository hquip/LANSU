package server

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"lansu/db"
	"xbai/scope"
)

func TestControllerWaitWakesForNewMaterialBeforeFixedDeadline(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	row, task := createSyntheticManagedTask(t, s, ctx, "worker")
	baseline, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil {
		t.Fatal(err)
	}
	updates := make(chan error, 1)
	go func() {
		timer := time.NewTimer(75 * time.Millisecond)
		defer timer.Stop()
		<-timer.C
		_, err := s.m.pg.SaveResearchItem(ctx, row.TaskID, "feature", "new-material", 0, db.ResearchPayload{Title: "New local material", State: "open", Purpose: "Explain fixture", NormalFlow: []string{"local input -> local consumer"}})
		updates <- err
	}()
	start := time.Now()
	changed, ok, err := s.waitControllerUpdates(ctx, c.ID, []string{task.ID}, baseline.cursor(), 3*time.Second, false)
	if updateErr := <-updates; updateErr != nil {
		t.Fatal(updateErr)
	}
	if err != nil || !ok || len(changed.Tasks) != 1 || changed.Tasks[0].ResearchCount != baseline.Tasks[0].ResearchCount+1 {
		t.Fatal("new material did not wake the controller", err)
	}
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("material waited for fixed deadline: %s", elapsed)
	}
	t.Logf("new saved material woke controller in %s (3s wait requested)", time.Since(start))
}

func TestControllerWaitSeesReadyAssistantAcrossTasksWithoutCollectingIt(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	_, task := createSyntheticManagedTask(t, s, ctx, "worker")
	_, frame, err := s.delegationCaller(ctx)
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.m.pg.CreateAgentDelegation(ctx, c.ID, c.ID, frame.RunID, 1, "js_analyst", "native", "Local synthetic fixture only", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	baseline, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil {
		t.Fatal(err)
	}
	updates := make(chan error, 1)
	go func() {
		timer := time.NewTimer(75 * time.Millisecond)
		defer timer.Stop()
		<-timer.C
		updates <- s.m.pg.FinishAgentDelegation(job.ID, "completed", "private-result-fixture-not-in-watch", "", nil)
	}()
	start := time.Now()
	state, changed, err := s.waitControllerUpdates(ctx, c.ID, []string{task.ID}, baseline.cursor(), 3*time.Second, false)
	if updateErr := <-updates; updateErr != nil {
		t.Fatal(updateErr)
	}
	if err != nil || !changed || len(state.readyResults()) != 1 || state.readyResults()[0] != job.ID || time.Since(start) >= 2*time.Second {
		t.Fatal("assistant completion remained blocked behind task wait", err)
	}
	actual, err := s.m.pg.AgentDelegation(job.ID)
	if err != nil || actual.Delivered {
		t.Fatal("watching a result silently collected it", err)
	}
	body, _ := json.Marshal(state)
	if strings.Contains(string(body), "private-result-fixture") {
		t.Fatal("lightweight watcher repeated an assistant output")
	}
	t.Logf("assistant result woke controller in %s (3s wait requested)", time.Since(start))
}

func TestControllerWaitCompactTimeoutCancellationAndOwnership(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	_, task := createSyntheticManagedTask(t, s, ctx, "worker")
	baseline, err := s.controllerUpdateSnapshot(ctx, c.ID, []string{task.ID})
	if err != nil {
		t.Fatal(err)
	}
	state, changed, err := s.waitControllerUpdates(ctx, c.ID, []string{task.ID}, baseline.cursor(), 40*time.Millisecond, false)
	if err != nil || changed || state.cursor() != baseline.cursor() {
		t.Fatal("quiet wait fabricated progress", err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	cancel()
	if _, _, err = s.waitControllerUpdates(cancelCtx, c.ID, []string{task.ID}, baseline.cursor(), 3*time.Second, false); err == nil {
		t.Fatal("cancelled wait continued")
	}
	args, _ := json.Marshal(map[string]any{"task_ids": []string{task.ID}, "cursor": baseline.cursor(), "wait_seconds": 0})
	output, err := s.waitAgentUpdatesTool().Call(ctx, string(args), scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var response map[string]json.RawMessage
	if json.Unmarshal([]byte(output), &response) != nil || response["tasks"] != nil || response["delegations"] != nil || response["cursor"] == nil {
		t.Fatal("unchanged snapshot still repeats task/assistant detail")
	}
	foreign, err := s.m.pg.CreateConversation("auto", "Foreign local fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.waitAgentUpdatesTool().Call(s.prepareDelegationContext(context.Background(), foreign), string(args), scope.Scope{}); err == nil {
		t.Fatal("foreign controller observed task progress")
	}
}

func TestControllerLegacyGetTaskWaitReturnsOnChange(t *testing.T) {
	s, _, ctx := managedTaskFixture(t)
	row, task := createSyntheticManagedTask(t, s, ctx, "worker")
	updates := make(chan error, 1)
	go func() {
		timer := time.NewTimer(100 * time.Millisecond)
		defer timer.Stop()
		<-timer.C
		_, err := s.m.pg.SaveResearchItem(ctx, row.TaskID, "feature", "legacy-wait", 0, db.ResearchPayload{Title: "New fixture", State: "open", Purpose: "Read fixture", NormalFlow: []string{"local input -> local consumer"}})
		updates <- err
	}()
	var toolFound bool
	start := time.Now()
	for _, tool := range s.managedTaskTools() {
		if tool.Spec().Name != "get_agent_task" {
			continue
		}
		toolFound = true
		args, _ := json.Marshal(map[string]any{"task_id": task.ID, "wait_seconds": 3})
		result, err := tool.Call(ctx, string(args), scope.Scope{})
		if err != nil || !strings.Contains(string(result), "New fixture") {
			t.Fatal("legacy get_agent_task missed material change", err)
		}
		break
	}
	if updateErr := <-updates; updateErr != nil {
		t.Fatal(updateErr)
	}
	if !toolFound || time.Since(start) >= 2*time.Second {
		t.Fatal("legacy query still waited the entire timeout")
	}
	t.Logf("get_agent_task(wait_seconds=3) returned in %s for task %s", time.Since(start), fmt.Sprint(row.TaskID))
}
