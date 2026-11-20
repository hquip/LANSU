package agent

import (
	"context"
	"encoding/json"
	"errors"
	"lansu/db"
	"strings"
	"testing"

	"xbai/llm"
	session "xbai/session"
	actool "xbai/tool"
)

func TestProgressSubmissionReportsAllInvalidFieldsAndPersistsOnlyAfterCorrection(t *testing.T) {
	r, saved := testInvestigation(t)
	input := map[string]any{"status": "complete", "summary": "local validation", "unresolved": []string{"actual missing condition"}, "hypotheses": []map[string]any{{"question": "check local result", "expected": "expected result", "observed": "actual result", "alternative_explanation": "normal behavior still possible", "verdict": "inconclusive", "evidence_ids": []string{"foreign"}, "control_evidence_ids": []string{}}}, "criteria_results": []map[string]any{{"criterion_index": 0, "observed": "task-level description", "outcome": "met", "evidence_ids": []string{}}}}
	raw, _ := json.Marshal(input)
	result, err := actool.CallResult(t.Context(), r.tools()[1], raw, nil)
	if err != nil || !result.IsError {
		t.Fatal("invalid checkpoint did not return repair feedback", err)
	}
	var feedback struct {
		Saved  bool                      `json:"saved"`
		Issues []progressValidationIssue `json:"validation_errors"`
	}
	if json.Unmarshal([]byte(result.Output), &feedback) != nil || feedback.Saved {
		t.Fatal("invalid repair response")
	}
	paths := map[string]bool{}
	for _, issue := range feedback.Issues {
		paths[issue.Path] = true
	}
	for _, path := range []string{"business_purpose", "normal_behavior", "security_boundary", "unresolved", "hypotheses[0].verdict", "hypotheses[0].evidence_ids[0]", "hypotheses[0].control_evidence_ids", "criteria_results"} {
		if !paths[path] {
			t.Fatal("one-pass diagnostic missed a defect", path)
		}
	}
	if r.review != nil || saved.Validated {
		t.Fatal("invalid checkpoint was persisted or acknowledged")
	}
	raw, _ = json.Marshal(completeInvestigationInput(r))
	result, err = actool.CallResult(t.Context(), r.tools()[1], raw, nil)
	if err != nil || result.IsError || !saved.Validated || saved.Status != "complete" {
		t.Fatal("corrected checkpoint did not pass original validation", err)
	}
}

func TestNativeProgressInputValidationRepairsOnceWithoutRejectingTheWholeToolBatch(t *testing.T) {
	r, saved := testInvestigation(t)
	turn := 0
	provider := executionPolicyProvider{call: func(request llm.CompletionRequest) llm.ChatMessage {
		turn++
		if turn <= 2 {
			input := map[string]any{"status": "complete", "summary": "needs field repair"}
			if turn == 2 {
				input = completeInvestigationInput(r)
			}
			body, _ := json.Marshal(input)
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: []string{"invalid-progress", "corrected-progress"}[turn-1], Name: "save_investigation_progress", Input: body}})
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("Actual saved progress is complete; no vulnerability claim")})
	}}
	failed := 0
	_, reason, err := captureRun(t.Context(), session.Options{Provider: provider, NonStreaming: true, Tools: r.tools(), Hooks: r, MaxTurns: 4, WorkingDir: t.TempDir(), DisableBackgroundTasks: true}, "Repair only the checkpoint fields", func(a db.Activity) {
		if a.Kind == "tool_result" && a.IsError {
			failed++
			if a.Tool != "save_investigation_progress" || a.ToolUseID != "invalid-progress" {
				t.Error("domain rejection lost its tool identity")
			}
			var metadata map[string]any
			_ = json.Unmarshal(a.Metadata, &metadata)
			if metadata["failure_stage"] != "progress_validation" || metadata["validation_errors_count"].(float64) < 2 {
				t.Error("domain rejection lost its grouped validation diagnosis")
			}
		}
	})
	if err != nil || reason != session.ReasonCompleted || failed != 1 || !saved.Validated || turn != 3 {
		t.Fatal("domain repair did not close in one correction", reason, err, failed, turn)
	}
}

func TestProgressStorageFailureDoesNotRequestFieldChangesOrExposeBackendDetails(t *testing.T) {
	r, _ := testInvestigation(t)
	r.save = func(context.Context, db.InvestigationProgress) error { return errors.New("private backend diagnostic") }
	raw, _ := json.Marshal(completeInvestigationInput(r))
	result, err := actool.CallResult(t.Context(), r.tools()[1], raw, nil)
	var feedback map[string]json.RawMessage
	if err != nil || !result.IsError || json.Unmarshal([]byte(result.Output), &feedback) != nil {
		t.Fatal("storage failure was not reported", err)
	}
	if string(feedback["error_code"]) != `"persistence_failed"` || feedback["validation_errors"] != nil || strings.Contains(result.Output, "private backend diagnostic") || r.review != nil {
		t.Fatal("storage failure was misclassified, exposed, or acknowledged")
	}
}
