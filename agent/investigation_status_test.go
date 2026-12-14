package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
	"xbai/llm"
	"xbai/permission"
	session "xbai/session"
	actool "xbai/tool"
)

func saveProgress(t *testing.T, r *investigationRun, input map[string]any) (actool.Result, map[string]json.RawMessage) {
	t.Helper()
	raw, _ := json.Marshal(input)
	result, err := actool.CallResult(t.Context(), r.tools()[1], raw, nil)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]json.RawMessage
	if json.Unmarshal([]byte(result.Output), &out) != nil {
		t.Fatalf("invalid save output: %s", result.Output)
	}
	return result, out
}

func TestCompleteWithPendingWorkIsSavedAsContinueOnlyWhenContinueIsSatisfied(t *testing.T) {
	r, saved := testInvestigation(t)
	r.criteria = []string{"check cross-user read"}
	input := completeInvestigationInput(r)
	input["criteria_results"] = []map[string]any{{"criterion_index": 0, "observed": "only owner path checked", "outcome": "unresolved", "evidence_ids": []string{r.order[0]}}}
	input["next_action"] = "compare user B on the same object"
	input["expected_observation"] = "403 for B or A's payload"
	result, out := saveProgress(t, r, input)
	if result.IsError || saved.Status != "continue" || !saved.Validated || len(saved.Unresolved) != 1 || !strings.Contains(saved.Unresolved[0], "check cross-user read") {
		t.Fatalf("pending complete was not saved as continue: %s", result.Output)
	}
	var adjusted progressStatusAdjustment
	if json.Unmarshal(out["status_adjusted"], &adjusted) != nil || adjusted.Requested != "complete" || adjusted.Saved != "continue" || len(adjusted.Pending) != 1 || adjusted.Pending[0] != "criteria_results[0].outcome" {
		t.Fatalf("status adjustment not reported: %s", result.Output)
	}

	r, saved = testInvestigation(t)
	input = completeInvestigationInput(r)
	input["unresolved"] = []string{"consumer behavior unknown"}
	result, out = saveProgress(t, r, input)
	if !result.IsError || saved.Validated || !strings.Contains(string(out["validation_errors"]), "next_action/expected_observation") {
		t.Fatalf("complete with unresolved and no next step must be rejected with exact fields: %s", result.Output)
	}
}

func TestCompleteWithBlockerIsSavedAsBlockedOrRejected(t *testing.T) {
	r, saved := testInvestigation(t)
	input := completeInvestigationInput(r)
	input["blocker"] = "B account session expired"
	input["resume_condition"] = "B re-authenticated"
	result, out := saveProgress(t, r, input)
	if result.IsError || saved.Status != "blocked" || out["status_adjusted"] == nil {
		t.Fatalf("complete with blocker was not saved as blocked: %s", result.Output)
	}

	r, saved = testInvestigation(t)
	input = completeInvestigationInput(r)
	input["blocker"] = "B account session expired"
	result, out = saveProgress(t, r, input)
	if !result.IsError || saved.Validated || !strings.Contains(string(out["validation_errors"]), `"path":"blocker"`) {
		t.Fatalf("complete with an open blocker was accepted: %s", result.Output)
	}
}

func TestCompleteIgnoresPlaceholderUnresolvedButKeepsRealOnes(t *testing.T) {
	r, saved := testInvestigation(t)
	input := completeInvestigationInput(r)
	input["unresolved"] = []string{"无", " N/A ", "暂无。"}
	input["blocker"] = "无"
	result, out := saveProgress(t, r, input)
	if result.IsError || saved.Status != "complete" || len(saved.Unresolved) != 0 || saved.Blocker != "" || out["status_adjusted"] != nil {
		t.Fatalf("placeholder unresolved blocked completion: %s", result.Output)
	}

	r, saved = testInvestigation(t)
	input = completeInvestigationInput(r)
	input["unresolved"] = []string{"无", "consumer behavior unknown"}
	result, _ = saveProgress(t, r, input)
	if !result.IsError || saved.Validated {
		t.Fatal("real unresolved question was dropped with the placeholder")
	}
}

type unwrapOnlyTool struct{ actool.Tool }

func (d unwrapOnlyTool) Unwrap() actool.Tool { return d.Tool }

func TestGuardedToolKeepsRawInputThroughOtherDecorators(t *testing.T) {
	r, _ := testInvestigation(t)
	if !actool.AcceptsRawInput(guardPanic(unwrapOnlyTool{r.tools()[1]})) {
		t.Fatal("save_investigation_progress lost its raw-input contract behind decorators")
	}
	if actool.AcceptsRawInput(guardPanic(unwrapOnlyTool{r.tools()[0]})) {
		t.Fatal("strict tool became raw-input")
	}
}

// Malformed shapes that normalizeProgressInput repairs must reach it through the
// decorated catalog tool instead of failing native batch preflight.
func TestDecoratedProgressToolNormalizesShapesStrictPreflightWouldReject(t *testing.T) {
	r, saved := testInvestigation(t)
	h := completeInvestigationInput(r)["hypotheses"].([]db.InvestigationHypothesis)[0]
	single := completeInvestigationInput(r)
	single["hypotheses"] = h
	singleBody, _ := json.Marshal(single)
	encoded, _ := json.Marshal(string(singleBody))
	bodies := []json.RawMessage{singleBody, encoded}
	turn := 0
	provider := executionPolicyProvider{call: func(llm.CompletionRequest) llm.ChatMessage {
		turn++
		if turn <= len(bodies) {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: []string{"single-object", "string-encoded"}[turn-1], Name: "save_investigation_progress", Input: bodies[turn-1]}})
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("saved")})
	}}
	tools := r.tools()
	for i := range tools {
		tools[i] = guardPanic(unwrapOnlyTool{tools[i]})
	}
	failed := 0
	_, reason, err := captureRun(t.Context(), session.Options{Provider: provider, NonStreaming: true, Tools: tools, Hooks: r, PermissionMode: permission.ModeTrusted, MaxTurns: 4, WorkingDir: t.TempDir(), DisableBackgroundTasks: true}, "save progress", func(a db.Activity) {
		if a.Kind == "tool_result" && a.IsError {
			failed++
			t.Logf("rejected %s: %s", a.ToolUseID, a.Detail)
		}
	})
	if err != nil || reason != session.ReasonCompleted || failed != 0 || turn != 3 || !saved.Validated || saved.Status != "complete" || len(saved.Hypotheses) != 1 {
		t.Fatal("repairable progress shape was rejected before normalization", reason, err, failed, turn)
	}
}

func TestCompleteWithBlockerNeverBecomesContinue(t *testing.T) {
	withPlan := func(r *investigationRun) map[string]any {
		input := completeInvestigationInput(r)
		input["blocker"] = "source file missing"
		input["unresolved"] = []string{"review the upload handler"}
		input["next_action"] = "read the handler source"
		input["expected_observation"] = "server-side type check"
		return input
	}
	r, saved := testInvestigation(t)
	result, out := saveProgress(t, r, withPlan(r))
	if !result.IsError || saved.Validated || !strings.Contains(string(out["validation_errors"]), `"path":"blocker"`) {
		t.Fatalf("blocked work with a continuation plan was saved without resume_condition: %s", result.Output)
	}

	r, saved = testInvestigation(t)
	input := withPlan(r)
	input["resume_condition"] = "source file uploaded"
	result, out = saveProgress(t, r, input)
	var adjusted progressStatusAdjustment
	if result.IsError || saved.Status != "blocked" || json.Unmarshal(out["status_adjusted"], &adjusted) != nil || adjusted.Saved != "blocked" {
		t.Fatalf("complete with a real blocker must be saved only as blocked: %s", result.Output)
	}
}

func TestCriterionIndexMustBeExplicit(t *testing.T) {
	met := func(r *investigationRun, criterion map[string]any) map[string]any {
		r.criteria = []string{"check cross-user read"}
		input := completeInvestigationInput(r)
		criterion["observed"] = "B read A's object"
		criterion["outcome"] = "met"
		criterion["evidence_ids"] = []string{r.order[1]}
		input["criteria_results"] = []map[string]any{criterion}
		return input
	}
	for name, criterion := range map[string]map[string]any{"omitted": {}, "null": {"criterion_index": nil}, "null alias": {"index": nil}} {
		r, saved := testInvestigation(t)
		result, out := saveProgress(t, r, met(r, criterion))
		if !result.IsError || saved.Validated || !strings.Contains(string(out["validation_errors"]), `"path":"criteria_results[0].criterion_index"`) {
			t.Fatalf("%s criterion_index was counted as criterion 0: %s", name, result.Output)
		}
	}
	for name, criterion := range map[string]map[string]any{"zero": {"criterion_index": 0}, "string zero": {"criterion_index": "0"}, "alias": {"index": 0}} {
		r, saved := testInvestigation(t)
		if result, _ := saveProgress(t, r, met(r, criterion)); result.IsError || saved.Status != "complete" {
			t.Fatalf("%s explicit criterion_index rejected: %s", name, result.Output)
		}
	}
}
