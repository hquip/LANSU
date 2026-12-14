package agent

import (
	"context"
	"encoding/json"
	"errors"
	"lansu/db"
	"strconv"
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

func TestProgressSubmissionResolvesToolUseIDAndNormalizesContinueDefaults(t *testing.T) {
	r, saved := testInvestigation(t)
	// Attach a known ToolUseID to the first recorded evidence entry.
	firstEvID := r.order[0]
	ev := r.evidence[firstEvID]
	ev.ToolUseID = "toolu_test_call_01"
	r.evidence[firstEvID] = ev

	input := map[string]any{
		"status":               "CONTINUE",
		"summary":              "mid-flight checkpoint using tool_use_id",
		"next_action":          "verify role B response body against baseline",
		"expected_observation": "403 or distinct owner payload",
		"hypotheses": []map[string]any{{
			"question":                "does role B see role A order?",
			"expected":                "403 forbidden",
			"observed":                "200 with order metadata",
			"alternative_explanation": "public order summary endpoint",
			"verdict":                 "INCONCLUSIVE",
			"evidence_ids":            []string{"toolu_test_call_01"},
			"control_evidence_ids":    []string{},
		}},
	}
	raw, _ := json.Marshal(input)
	result, err := actool.CallResult(t.Context(), r.tools()[1], raw, nil)
	if err != nil || result.IsError || !saved.Validated || saved.Status != "continue" {
		t.Fatalf("expected normalized continue checkpoint to succeed: err=%v out=%s", err, result.Output)
	}
	if len(saved.Hypotheses) != 1 || saved.Hypotheses[0].EvidenceIDs[0] != firstEvID {
		t.Fatalf("expected tool_use_id to resolve to %s, got %+v", firstEvID, saved.Hypotheses)
	}
	if len(saved.Unresolved) == 0 || saved.ExpectedObservation == "" {
		t.Fatalf("expected continue defaults to populate unresolved & expected_observation, got %+v", saved)
	}
}

func TestProgressSubmissionToleratesCommonFormattingVariance(t *testing.T) {
	r, saved := testInvestigation(t)
	r.criteria = []string{"verify local handoff"}
	ids := append([]string{}, r.order...)
	input := map[string]any{
		"Status": " Complete ", "summary": "local validation", "businessPurpose": "purpose", "normal-behavior": "normal", "securityBoundary": "boundary",
		"hypotheses": map[string]any{"question": "q", "expected": "e", "observed": "o", "alternative": "alt", "verdict": "Refuted",
			"evidence":           ids[0] + " (" + r.evidence[ids[0]].Tool + ")",
			"controlEvidenceIds": []string{strings.ToUpper(strings.TrimPrefix(ids[len(ids)-1], "ev_")), ids[len(ids)-1]},
		},
	}
	for i := range r.criteria {
		input["criteria"] = append(asList(input["criteria"]), map[string]any{"index": strconv.Itoa(i), "observed": "met", "outcome": "met", "evidence_ids": ids[0][:12]})
	}
	raw, _ := json.Marshal(input)
	if _, err := r.submit(t.Context(), raw); err != nil {
		t.Fatal("formatting variance rejected", err)
	}
	if !saved.Validated || saved.Status != "complete" || len(saved.Hypotheses[0].ControlEvidenceIDs) != 1 || len(saved.CriteriaResults) != 1 || saved.CriteriaResults[0].EvidenceIDs[0] != ids[0] || saved.Hypotheses[0].EvidenceIDs[0] != ids[0] {
		t.Fatal("normalized checkpoint not saved as canonical", saved.Hypotheses)
	}
}

func asList(v any) []any {
	if l, ok := v.([]any); ok {
		return l
	}
	return nil
}

func TestProgressSubmissionContinueNeedsNoEvidenceAndErrorsListAvailableIDs(t *testing.T) {
	r, saved := testInvestigation(t)
	raw, _ := json.Marshal(map[string]any{"status": "continue", "summary": "s", "unresolved": "consumer unknown", "next_action": "n", "expected_observation": "x", "hypotheses": []map[string]any{{"question": "q", "expected": "e", "observed": "o", "alternative_explanation": "a", "verdict": "inconclusive"}}})
	if _, err := r.submit(t.Context(), raw); err != nil || !saved.Validated || saved.Unresolved[0] != "consumer unknown" {
		t.Fatal("continue checkpoint without evidence IDs rejected", err)
	}
	raw, _ = json.Marshal(map[string]any{"status": "continue", "summary": "s", "bogus": 1, "hypotheses": []map[string]any{{"question": "q", "expected": "e", "observed": "o", "alternative_explanation": "a", "verdict": "inconclusive", "evidence_ids": []string{"ev_nothere"}}}})
	result, err := actool.CallResult(t.Context(), r.tools()[1], raw, nil)
	if err != nil || !result.IsError {
		t.Fatal("invalid input accepted", err)
	}
	var feedback struct {
		Issues    []progressValidationIssue `json:"validation_errors"`
		Available []map[string]string       `json:"available_evidence"`
		Required  map[string][]string       `json:"required_fields_by_status"`
	}
	if json.Unmarshal([]byte(result.Output), &feedback) != nil || len(feedback.Available) == 0 || feedback.Available[0]["id"] == "" || strings.Contains(feedback.Available[0]["id"], " ") || len(feedback.Required["continue"]) == 0 {
		t.Fatal("repair response lacks usable evidence IDs or required fields", result.Output)
	}
	if len(feedback.Issues) != 1 || feedback.Issues[0].Path != "bogus" || feedback.Issues[0].Code != "unknown_field" {
		t.Fatal("unknown field not reported by path", feedback.Issues)
	}
}

func TestProgressEvidenceResolutionRejectsAmbiguousOrForeignIDs(t *testing.T) {
	r, _ := testInvestigation(t)
	r.evidence["ev_aaaaaaaa11111111111a"] = db.InvestigationEvidence{ID: "ev_aaaaaaaa11111111111a"}
	r.evidence["ev_aaaaaaaa22222222222b"] = db.InvestigationEvidence{ID: "ev_aaaaaaaa22222222222b"}
	if got := r.resolveEvidenceID("ev_aaaaaaaa", nil); got != "ev_aaaaaaaa" {
		t.Fatal("ambiguous prefix resolved", got)
	}
	if got := r.resolveEvidenceID("ev_aaa", nil); r.evidence[got].ID != "" {
		t.Fatal("short prefix resolved", got)
	}
	if got := r.resolveEvidenceID("foreign", nil); got != "foreign" {
		t.Fatal("foreign ID rewritten", got)
	}
}

func TestProgressSubmissionRejectsTrailingCheckpointData(t *testing.T) {
	r, saved := testInvestigation(t)
	blocked, _ := json.Marshal(map[string]any{"status": "blocked", "summary": "s", "blocker": "b", "resume_condition": "c"})
	second, _ := json.Marshal(map[string]any{"status": "continue", "summary": "s", "unresolved": []string{"u"}, "next_action": "n", "expected_observation": "x"})
	for _, raw := range [][]byte{append(append([]byte{}, blocked...), second...), func() []byte { b, _ := json.Marshal(string(blocked) + string(second)); return b }()} {
		_, err := r.submit(t.Context(), raw)
		var validation *progressValidationError
		if !errors.As(err, &validation) || validation.Issues[0].Code != "invalid_json" || saved.Validated {
			t.Fatal("concatenated checkpoint objects were accepted", err)
		}
	}
}

func TestProgressEvidenceListKeepsEveryReference(t *testing.T) {
	r, saved := testInvestigation(t)
	a, b := r.order[0], r.order[1]
	tool := r.evidence[a].Tool
	input := completeInvestigationInput(r)
	input["hypotheses"] = []map[string]any{{"question": "q", "expected": "e", "observed": "o", "alternative_explanation": "a", "verdict": "supported", "evidence_ids": a + " " + b, "control_evidence_ids": a + " (" + tool + "), " + b}}
	raw, _ := json.Marshal(input)
	if _, err := r.submit(t.Context(), raw); err != nil || len(saved.Hypotheses[0].EvidenceIDs) != 2 || len(saved.Hypotheses[0].ControlEvidenceIDs) != 2 {
		t.Fatal("space separated or annotated IDs lost a reference", err, saved.Hypotheses)
	}
	for _, bad := range []string{a + " " + b, a + " (OtherTool)", a + " trailing"} {
		if got := r.resolveEvidenceID(bad, nil); got != bad {
			t.Fatal("unrecognized suffix silently dropped", bad, got)
		}
	}
	if got := r.resolveEvidenceID(a+" ("+tool+")", nil); got != a {
		t.Fatal("matching tool annotation not stripped", got)
	}
}

func TestProgressEvidenceErrorKeepsOriginalIndex(t *testing.T) {
	r, saved := testInvestigation(t)
	a := r.order[0]
	input := completeInvestigationInput(r)
	input["hypotheses"].([]db.InvestigationHypothesis)[0].EvidenceIDs = []string{a, strings.ToUpper(a), "ev_unknown"}
	raw, _ := json.Marshal(input)
	_, err := r.submit(t.Context(), raw)
	if err == nil || !strings.Contains(err.Error(), "hypotheses[0].evidence_ids[2]") || strings.Contains(err.Error(), "evidence_ids[1]") {
		t.Fatal("unknown evidence reported at a shifted index", err)
	}
	input["hypotheses"].([]db.InvestigationHypothesis)[0].EvidenceIDs = []string{a, strings.ToUpper(a)}
	raw, _ = json.Marshal(input)
	if _, err = r.submit(t.Context(), raw); err != nil || len(saved.Hypotheses[0].EvidenceIDs) != 1 {
		t.Fatal("equivalent references not deduplicated on save", err)
	}
}

func TestProgressEvidenceListSplitsOnFullWidthSpace(t *testing.T) {
	r, saved := testInvestigation(t)
	a, b := r.order[0], r.order[1]
	input := completeInvestigationInput(r)
	input["hypotheses"] = []map[string]any{{"question": "q", "expected": "e", "observed": "o", "alternative_explanation": "a", "verdict": "supported", "evidence_ids": a + "\u3000" + b, "control_evidence_ids": a + ",\u3000" + b + "\u3000(" + r.evidence[b].Tool + ")"}}
	raw, _ := json.Marshal(input)
	if _, err := r.submit(t.Context(), raw); err != nil || len(saved.Hypotheses[0].EvidenceIDs) != 2 || len(saved.Hypotheses[0].ControlEvidenceIDs) != 2 {
		t.Fatal("full-width space separated IDs lost a reference", err, saved.Hypotheses)
	}
}
