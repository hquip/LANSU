package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/db"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"xbai/scope"
)

func completedJSControllerFixture(t *testing.T, counts ...int) (*Server, *db.AgentDelegation, context.Context) {
	t.Helper()
	s, job, m, _, childCtx, _ := jsAnalysisJobFixture(t, false)
	if e := s.m.pg.StartAgentDelegation(job.ID); e != nil {
		t.Fatal(e)
	}
	delivery := validJSFixtureDelivery(m)
	count := 120
	if len(counts) > 0 {
		count = counts[0]
	}
	for i := 0; i < count; i++ {
		delivery.Flows = append(delivery.Flows, jsDeliveryFlow{SourceID: m.Sources[0].ID, Line: 1, Source: "fixture input", Sink: "fixture consumer", Basis: strings.Repeat("保留未读区间与UTF8边界", 35), Confidence: "inferred"})
	}
	writeJSFixtureDelivery(t, s, job, delivery)
	if e := s.validateJSAnalysisDelivery(childCtx, job, true); e != nil {
		t.Fatal(e)
	}
	parent := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ParentConversationID))
	child := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID))
	artifacts := []map[string]any{}
	for _, name := range []string{"js-analysis.json", "js-analysis.md"} {
		path := filepath.Join("delegations", fmt.Sprint(job.ID), name)
		size, hash, e := copyDelegationArtifact(child, name, parent, path, "")
		if e != nil {
			t.Fatal(e)
		}
		artifacts = append(artifacts, map[string]any{"path": filepath.ToSlash(path), "size": size, "sha256": hash})
	}
	encoded, _ := json.Marshal(artifacts)
	if e := s.m.pg.FinishAgentDelegation(job.ID, "completed", "Owned paged result", "", encoded); e != nil {
		t.Fatal(e)
	}
	owner, e := s.m.pg.GetConversation(job.ParentConversationID)
	if e != nil {
		t.Fatal(e)
	}
	return s, job, s.prepareDelegationContext(s.ctx, owner)
}

func TestControllerJSWrongAndRepeatedOffsetsRecoverAndOmissionContinues(t *testing.T) {
	s, job, ctx := completedJSControllerFixture(t)
	read := func(offset *int) map[string]any {
		t.Helper()
		args := map[string]any{"delegation_id": job.ID}
		if offset != nil {
			args["analysis_offset"] = *offset
		}
		body, _ := json.Marshal(args)
		value, e := s.readAgentResultTool(ctx, body, false)
		if e != nil || value.IsError {
			t.Fatalf("continuation failed: %v %s", e, value.Output)
		}
		var out map[string]any
		if e = json.Unmarshal([]byte(value.Output), &out); e != nil {
			t.Fatal(e)
		}
		return out["analysis_page"].(map[string]any)
	}
	first := read(nil)
	if first["next_offset"].(float64) < 8189 || first["next_offset"].(float64) > 8192 || first["complete"] != false {
		t.Fatal("first page unavailable")
	}
	wrong := 16384
	recovered := read(&wrong)
	if recovered["offset"] != first["next_offset"] || recovered["offset_corrected"] != true || recovered["complete"] != false {
		t.Fatal("jumped cursor did not return actual unread bytes")
	}
	zero := 0
	again := read(&zero)
	if again["offset"] != recovered["next_offset"] || again["offset_corrected"] != true {
		t.Fatal("repeated first page failed to advance")
	}
	for again["complete"] != true {
		again = read(nil)
	}
	stored, _ := s.m.pg.AgentDelegation(job.ID)
	if !stored.Delivered || stored.ExecutorCollected {
		t.Fatal("read completion or independent receipts broken")
	}
}

func TestControllerWaitDrainsReadyPagesWithoutSleepingOrPrematureReceipt(t *testing.T) {
	s, job, ctx := completedJSControllerFixture(t)
	tool := s.waitAgentUpdatesTool()
	snapshot, e := s.controllerUpdateSnapshot(ctx, job.ParentConversationID, nil)
	if e != nil {
		t.Fatal(e)
	}
	observe, _ := json.Marshal(map[string]any{"cursor": snapshot.cursor(), "wait_seconds": 0, "collect_ready": false})
	value, e := tool.Call(ctx, string(observe), scope.Scope{})
	if e != nil || strings.Contains(value, `"delivery":`) {
		t.Fatal("observe-only mode collected data", e)
	}
	stored, _ := s.m.pg.AgentDelegation(job.ID)
	if stored.Delivered {
		t.Fatal("watch acknowledged unseen data")
	}
	cursor := snapshot.cursor()
	pages := 0
	for pages < 80 {
		raw, _ := json.Marshal(map[string]any{"cursor": cursor, "wait_seconds": 20})
		started := time.Now()
		value, e = tool.Call(ctx, string(raw), scope.Scope{})
		if e != nil {
			t.Fatal(e)
		}
		if time.Since(started) > 2*time.Second {
			t.Fatal("ready payload waited instead of collecting")
		}
		var result struct {
			Cursor   string `json:"cursor"`
			Delivery *struct {
				Result struct {
					Page struct {
						Complete bool `json:"complete"`
					} `json:"analysis_page"`
				} `json:"result"`
			} `json:"delivery"`
		}
		if json.Unmarshal([]byte(value), &result) != nil || result.Delivery == nil {
			t.Fatal("wait discarded a ready work package")
		}
		pages++
		cursor = result.Cursor
		stored, _ = s.m.pg.AgentDelegation(job.ID)
		if result.Delivery.Result.Page.Complete {
			if !stored.Delivered {
				t.Fatal("full result lacked receipt")
			}
			break
		}
		if stored.Delivered {
			t.Fatal("partial wait page acknowledged complete result")
		}
	}
	if pages < 3 || pages >= 80 {
		t.Fatal("large result not drained through waiting")
	}
	if stored.ExecutorCollected {
		t.Fatal("Auto read falsely acknowledged executor")
	}
}

func TestControllerWaitReturnsWorkflowStepPagesAndPreservesTask(t *testing.T) {
	s, _, row, task, ctx, _ := workflowFixture(t)
	step, _, e := s.m.pg.CreateTaskStep(ctx, stepInput(row, "drain-step", "assets"))
	if e != nil {
		t.Fatal(e)
	}
	if e = s.m.pg.FinishTaskStep(ctx, step.ID, "completed", map[string]any{"summary": strings.Repeat("本地流程结果", 4000)}); e != nil {
		t.Fatal(e)
	}
	tool := s.waitAgentUpdatesTool()
	for i := 0; i < 40; i++ {
		value, e := tool.Call(ctx, `{"task_ids":["`+task.ID+`"],"wait_seconds":0}`, scope.Scope{})
		if e != nil || !strings.Contains(value, `"kind":"task_step"`) {
			t.Fatal("step body not collected", e)
		}
		stored, _ := s.m.pg.TaskStep(ctx, step.ID)
		if stored.AutoCollected {
			if stored.ExecutorCollected || task.lifecycleSnapshot().Status != "running" {
				t.Fatal("step read changed executor receipt or task lifecycle")
			}
			return
		}
	}
	t.Fatal("step pages did not close")
}

func TestControllerDirectAnalysisBindsUniqueExecutorAndReusesOriginalRequest(t *testing.T) {
	s, owner, row, task, intent, _, record := executorAnalysisFixture(t)
	ctx := s.prepareDelegationContext(s.ctx, owner)
	args := map[string]any{"task_id": task.ID, "agent_key": "component_analyst", "instruction": "Owned component work package", "record_ids": []int64{record.ID}, "request_key": "same-owned-analysis"}
	body, _ := json.Marshal(args)
	call := func() db.AgentDelegation {
		t.Helper()
		out, e := s.delegateTaskAnalysisTool().Call(ctx, string(body), scope.Scope{})
		if e != nil {
			t.Fatal(e)
		}
		var job db.AgentDelegation
		if e = json.Unmarshal([]byte(out), &job); e != nil {
			t.Fatal(e)
		}
		return job
	}
	first := call()
	if first.RequestedByIntentID == nil || *first.RequestedByIntentID != intent || first.RequestedByAgent != "pentest" {
		t.Fatal("Auto analysis floated outside its sole running executor")
	}
	if e := task.Store.SetIntentState(intent, "done"); e != nil {
		t.Fatal(e)
	}
	next, e := task.Store.AddIntent(map[string]any{"summary": "Next owned fixture"}, 1, nil, "fixture")
	if e != nil {
		t.Fatal(e)
	}
	_ = task.Store.SetIntentState(next, "running")
	_, cancel := context.WithCancelCause(s.ctx)
	s.engine.registerWork(next, cancel)
	t.Cleanup(func() { _, finish := s.engine.detachWork(next); finish(nil) })
	retry := call()
	if retry.ID != first.ID || retry.RequestedByIntentID == nil || *retry.RequestedByIntentID != intent {
		t.Fatal("server-side executor change broke request replay")
	}
	index, e := s.controllerTaskMaterials(ctx, row, 0, 8)
	if e != nil {
		t.Fatal(e)
	}
	advice := index["analysis_advice"].([]map[string]any)
	found := false
	for _, item := range advice {
		if item["agent_key"] == "component_analyst" {
			found = true
			if item["state"] != "active" {
				t.Fatal("existing analysis advertised as new work")
			}
		}
	}
	if !found {
		t.Fatal("component guidance missing")
	}
}

func TestControllerAdviceRequiresActualMaterialAndSuggestsComponentFeature(t *testing.T) {
	s, owner, row, task, _, ctx, record := executorAnalysisFixture(t)
	index, e := s.controllerTaskMaterials(ctx, row, 0, 8)
	if e != nil {
		t.Fatal(e)
	}
	advice := index["analysis_advice"].([]map[string]any)
	componentFound := false
	for _, item := range advice {
		if item["agent_key"] == "component_analyst" {
			componentFound = true
			if item["state"] != "available" || len(item["record_ids"].([]int64)) != 1 || item["record_ids"].([]int64)[0] != record.ID {
				t.Fatal("saved feature did not yield a concrete component handoff")
			}
		}
	}
	if !componentFound {
		t.Fatal("component absent")
	}
	controllerCtx := s.prepareDelegationContext(s.ctx, owner)
	snapshot, e := s.controllerUpdateSnapshot(controllerCtx, owner.ID, []string{task.ID})
	if e != nil {
		t.Fatal(e)
	}
	actions := s.controllerAnalysisActions(controllerCtx, snapshot)
	matched := false
	for _, action := range actions {
		args := action["arguments"].(map[string]any)
		matched = matched || action["tool"] == "delegate_task_analysis" && args["agent_key"] == "component_analyst"
	}
	if !matched {
		t.Fatal("controller lacked a concrete component dispatch action")
	}
	empty := s.taskAnalysisAdvice(row, nil, nil, nil, false)
	for _, item := range empty {
		if item["state"] != "needs_material" {
			t.Fatal("empty analysis was advertised")
		}
	}
}

func TestControllerAnalysisBindingDoesNotGuessAmbiguousOrPausedExecutor(t *testing.T) {
	s, _, row, task, first, _, _ := executorAnalysisFixture(t)
	second, e := task.Store.AddIntent(map[string]any{"summary": "Second owned slot"}, 1, nil, "fixture")
	if e != nil {
		t.Fatal(e)
	}
	_ = task.Store.SetIntentState(second, "running")
	_, cancel := context.WithCancelCause(s.ctx)
	s.engine.registerWork(second, cancel)
	t.Cleanup(func() { _, finish := s.engine.detachWork(second); finish(nil) })
	origin, e := s.analysisExecutorOrigin(row, task, nil)
	if e != nil || origin.IntentID != 0 {
		t.Fatal("ambiguous executor was guessed", e)
	}
	origin, e = s.analysisExecutorOrigin(row, task, &first)
	if e != nil || origin.IntentID != first {
		t.Fatal("explicit owned executor was not selected", e)
	}
	invalid := int64(999999)
	if _, e = s.analysisExecutorOrigin(row, task, &invalid); e == nil {
		t.Fatal("foreign executor accepted")
	}
	if e = s.m.SetTaskPaused(task.ID, true); e != nil {
		t.Fatal(e)
	}
	origin, e = s.analysisExecutorOrigin(row, task, nil)
	if e != nil || origin.IntentID != 0 {
		t.Fatal("paused task acquired new executor work", e)
	}
	if _, e = s.analysisExecutorOrigin(row, task, &first); e == nil {
		t.Fatal("explicit executor revived paused task")
	}
}
