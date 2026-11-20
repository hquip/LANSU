package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lansu/db"
	"xbai/scope"
)

func TestAnalysisCompletionNoticeDoesNotInterruptCollectionOrEraseCorrections(t *testing.T) {
	s, c, _, _, intent, ctx, item := executorAnalysisFixture(t)
	out, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": "component_analyst", "instruction": "Analyze saved fixture", "record_ids": []int64{item.ID}})
	if err != nil {
		t.Fatal(err)
	}
	var job db.AgentDelegation
	if json.Unmarshal([]byte(out), &job) != nil {
		t.Fatal("invalid delegation")
	}
	path := filepath.Join(s.m.dir, "sessions", s.convBusyKey(c.ID), "delegations", fmt.Sprint(job.ID))
	if err = os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
	for _, name := range job.OutputFiles {
		if err = os.WriteFile(filepath.Join(path, name), []byte(`{"summary":"actual saved fixture"}`), 0600); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.m.pg.FinishAgentDelegation(job.ID, "completed", "fixture complete", "", nil); err != nil {
		t.Fatal(err)
	}
	s.notifyExecutorAnalysis(&job, "completed")
	hooks := steerHooks{drain: func() (string, bool) { return s.engine.drainSteer(intent) }, drainForTool: func(name string) (string, bool) { return s.engine.drainSteerForTool(intent, name) }}
	if blocked, _, _ := hooks.PreToolUse(ctx, "get_task_analysis_result", nil); blocked {
		t.Fatal("completion notification blocked its own result reader")
	}
	if err = s.engine.SteerWork(intent, "actual planner correction"); err != nil {
		t.Fatal(err)
	}
	if blocked, message, _ := hooks.PreToolUse(ctx, "get_task_analysis_result", nil); !blocked || !strings.Contains(message, "actual planner correction") {
		t.Fatal("result read skipped a real correction")
	}
	if _, err = executorTool(t, s, "get_task_analysis_result", ctx, map[string]any{"delegation_id": job.ID}); err != nil {
		t.Fatal(err)
	}
	if message, ok := s.engine.drainSteer(intent); ok {
		t.Fatal("successful collection left a stale notice", message)
	}
	// Completion may be enqueued after a fast reader has already collected it.
	s.notifyExecutorAnalysis(&job, "completed")
	if message, ok := s.engine.drainSteer(intent); ok {
		t.Fatal("late notification replayed an acknowledged analysis", message)
	}
}

func TestAnalysisNoticeStillPromptsBeforeUnrelatedWorkAndRespectsFeedback(t *testing.T) {
	s, _, row, _, intent, ctx, item := executorAnalysisFixture(t)
	out, err := executorTool(t, s, "request_task_analysis", ctx, map[string]any{"agent_key": "component_analyst", "instruction": "Analyze saved fixture", "record_ids": []int64{item.ID}})
	if err != nil {
		t.Fatal(err)
	}
	var job db.AgentDelegation
	_ = json.Unmarshal([]byte(out), &job)
	s.notifyExecutorAnalysis(&job, "failed")
	if _, ok := s.engine.drainSteerForTool(intent, "Bash"); !ok {
		t.Fatal("unread result notification no longer wakes unrelated work")
	}
	s.notifyExecutorAnalysis(&job, "failed")
	receipt, err := s.engine.queueTaskFeedback(ctx, row.TaskID, intent, row.ConversationID, "latency-correction", "user says inspect existing result before proceeding")
	if err != nil {
		t.Fatal(err)
	}
	if message, ok := s.engine.drainSteerForTool(intent, "get_task_analysis_result"); !ok || !strings.Contains(message, fmt.Sprint(receipt.ID)) {
		t.Fatal("user feedback was deferred by the fast reader")
	}
}

type analysisDeniedHooks struct{ fakeHooks }

func (analysisDeniedHooks) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return true, "existing guard remains authoritative", nil
}
func TestAnalysisFastReaderStillRespectsInnerGuard(t *testing.T) {
	hooks := steerHooks{drainForTool: func(string) (string, bool) { return "", false }, inner: analysisDeniedHooks{}}
	if blocked, message, _ := hooks.PreToolUse(t.Context(), "get_task_analysis_result", nil); !blocked || message != "existing guard remains authoritative" {
		t.Fatal("fast reader bypassed the original guard")
	}
}

func TestJSBundleBoundedResponseTracksOnlyActualReturnedSource(t *testing.T) {
	s, job, m, executorCtx, childCtx, original := jsAnalysisJobFixture(t, false)
	if err := s.m.pg.StartAgentDelegation(job.ID); err != nil {
		t.Fatal(err)
	}
	call := func(ctx context.Context, input string) (map[string]any, error) {
		out, err := s.inspectJSMaterialTool().Call(ctx, input, scope.Scope{})
		if err != nil {
			return nil, err
		}
		if len(out) > jsBundleLimit {
			t.Fatal("bundle exceeded output budget")
		}
		var value map[string]any
		err = json.Unmarshal([]byte(out), &value)
		return value, err
	}
	if _, err := call(executorCtx, `{"part":"bundle"}`); err == nil {
		t.Fatal("executor obtained child-only raw source")
	}
	if _, err := call(childCtx, `{"part":"bundle","offset":1}`); err == nil {
		t.Fatal("bundle accepted incompatible partial offsets")
	}
	_, parent, err := s.jsManifest(job)
	if err != nil {
		t.Fatal(err)
	}
	manifestPath := ""
	for _, name := range job.InputFiles {
		if filepath.Base(name) == "manifest.json" {
			manifestPath = filepath.Join(parent, name)
		}
	}
	actualManifest, err := os.ReadFile(manifestPath)
	if err != nil {
		t.Fatal(err)
	}
	oversized := *m
	oversized.Delivery = strings.Repeat("x", jsBundleLimit)
	encoded, _ := json.Marshal(oversized)
	if err = os.WriteFile(manifestPath, encoded, 0600); err != nil {
		t.Fatal(err)
	}
	result, err := call(childCtx, `{"part":"bundle"}`)
	if err != nil || result["bundle_available"] != false {
		t.Fatal("oversized serialized response did not fall back", err)
	}
	reads, _ := s.m.pg.JSMaterialReads(childCtx, job.ID)
	if len(reads) != 0 {
		t.Fatal("fallback acknowledged unread source")
	}
	if err = os.WriteFile(manifestPath, actualManifest, 0600); err != nil {
		t.Fatal(err)
	}
	inventoryPath := filepath.Join(parent, m.Sources[0].Inventory)
	inventory, err := os.ReadFile(inventoryPath)
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(inventoryPath, []byte(`{"tampered":true}`), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err = call(childCtx, `{"part":"bundle"}`); err == nil {
		t.Fatal("bundle accepted a modified AST")
	}
	reads, _ = s.m.pg.JSMaterialReads(childCtx, job.ID)
	if len(reads) != 0 {
		t.Fatal("failed integrity check acknowledged unread source")
	}
	if err = os.WriteFile(inventoryPath, inventory, 0600); err != nil {
		t.Fatal(err)
	}
	result, err = call(childCtx, `{"part":"bundle"}`)
	if err != nil || result["bundle_available"] != true || result["content"] != string(original) || result["inventory"] == nil || result["manifest"] == nil {
		t.Fatal("small source was not fully delivered", err)
	}
	reads, _ = s.m.pg.JSMaterialReads(childCtx, job.ID)
	if !reads[m.Sources[0].ID].Complete || reads[m.Sources[0].ID].ReadBytes != len(original) {
		t.Fatal("actual bundled read coverage missing")
	}
}

func TestJSBundleLargeInputFallsBackWithoutAcknowledgement(t *testing.T) {
	s, job, _, _, childCtx, _ := jsAnalysisJobFixture(t, true)
	if err := s.m.pg.StartAgentDelegation(job.ID); err != nil {
		t.Fatal(err)
	}
	out, err := s.inspectJSMaterialTool().Call(childCtx, `{"part":"bundle"}`, scope.Scope{})
	if err != nil || !strings.Contains(out, `"bundle_available":false`) {
		t.Fatal("large source did not retain paged reader", err)
	}
	reads, _ := s.m.pg.JSMaterialReads(childCtx, job.ID)
	if len(reads) != 0 {
		t.Fatal("large source was acknowledged without returning it")
	}
}

func TestJSBundleSchemaUpgradePreservesToolEdits(t *testing.T) {
	s, _, _, _, _, _, _ := executorAnalysisFixture(t)
	var beforeDescription string
	var beforeEnabled bool
	var beforeSchema []byte
	if err := s.m.pg.QueryRow(`SELECT description,enabled,schema FROM tools WHERE key='inspect_js_material'`).Scan(&beforeDescription, &beforeEnabled, &beforeSchema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = s.m.pg.Exec(`UPDATE tools SET description=$1,enabled=$2,schema=$3 WHERE key='inspect_js_material'`, beforeDescription, beforeEnabled, string(beforeSchema))
	})
	_, err := s.m.pg.Exec(`UPDATE tools SET enabled=false,description='user-owned description',schema=jsonb_set(schema,'{properties,part,enum}','["manifest","inventory","source"]') WHERE key='inspect_js_material'`)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.seedManagedTaskTools(); err != nil {
		t.Fatal(err)
	}
	var enabled bool
	var description string
	var schema []byte
	if err = s.m.pg.QueryRow(`SELECT enabled,description,schema FROM tools WHERE key='inspect_js_material'`).Scan(&enabled, &description, &schema); err != nil {
		t.Fatal(err)
	}
	if enabled || description != "user-owned description" || !strings.Contains(string(schema), `"bundle"`) {
		t.Fatal("schema upgrade overwrote user edits or omitted new enum")
	}
}
