package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func validationTestCommand(t *testing.T, store *ExplorationStore, key, detail string) {
	t.Helper()
	if _, err := store.AppendActivity(Activity{Worker: "w1", Kind: "tool_use", Tool: "Bash", ToolUseID: key, Detail: detail}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.AppendActivity(Activity{Worker: "w1", Kind: "tool_result", Tool: "Bash", ToolUseID: key, Detail: "result " + detail}); err != nil {
		t.Fatal(err)
	}
}

func validationTestDigests(t *testing.T, d *DB, task *Task, evidence []InvestigationEvidence) {
	t.Helper()
	intent, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"title": "validation digest fixture"}, 1, nil, "test")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(InvestigationProgress{Status: "in_progress", Evidence: evidence})
	if _, err = d.Exec(`UPDATE exploration_nodes SET payload=jsonb_set(payload,'{investigation}',jsonb_build_object('progress',$2::jsonb),true) WHERE id=$1`, intent, string(raw)); err != nil {
		t.Fatal(err)
	}
}

func validationTestValue(f *DBFinding, mode string, refs ...ValidationRef) FindingValidation {
	category := verificationCategory(f.VulnClass)
	checks := map[string]bool{}
	for _, key := range verificationChecks[category] {
		checks[key] = true
	}
	return FindingValidation{Category: category, Mode: mode, Target: "fixture.local", Identity: "user a / user b", Preconditions: "local fixture", Expected: "403", Observed: "200 other order", Impact: "reads other orders", Severity: f.Severity, SeverityReason: "cross-account read", Checks: checks, Evidence: refs}
}

func TestSubmitFindingValidationResolvesEvidenceDigestIDs(t *testing.T) {
	d, task, ids := caseTestDB(t)
	ctx := context.Background()
	f, err := d.GetFinding(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	key := fmt.Sprintf("ev-fixture-%d", task.ID)
	validationTestCommand(t, store, key+"-baseline", "curl normal")
	validationTestCommand(t, store, key+"-proof", "curl exploit")
	validationTestDigests(t, d, task, []InvestigationEvidence{
		{ID: "ev_aaaaaaaaaaaaaaaaaaa1", Tool: "Bash", ToolUseID: key + "-baseline"},
		{ID: "ev_bbbbbbbbbbbbbbbbbbb2", Tool: "Bash", ToolUseID: key + "-proof"},
	})

	other, otherTask, _ := caseTestDB(t)
	validationTestCommand(t, other.Exploration(otherTask.ExplorationID), key+"-foreign", "curl foreign")
	validationTestDigests(t, other, otherTask, []InvestigationEvidence{{ID: "ev_ccccccccccccccccccc3", Tool: "Bash", ToolUseID: key + "-foreign"}})
	foreign := validationTestValue(f, "live", ValidationRef{Kind: "command", ID: "ev_aaaaaaaaaaaaaaaaaaa1", Role: "baseline"}, ValidationRef{Kind: "command", ID: "ev_ccccccccccccccccccc3", Role: "proof"})
	if err = d.SubmitFindingValidation(ctx, f.ID, foreign, nil); err == nil || !strings.Contains(err.Error(), "ev_ccccccccccccccccccc3") {
		t.Fatalf("another task's ev_* must not resolve: %v", err)
	}

	value := validationTestValue(f, "live", ValidationRef{Kind: "command", ID: "EV-AAAAAAAAAAAAAAAAAAA1", Role: "baseline"}, ValidationRef{Kind: "command", ID: "ev_bbbbbbbbbbbb", Role: "proof"})
	if err = d.SubmitFindingValidation(ctx, f.ID, value, nil); err != nil {
		t.Fatalf("ev_* evidence should resolve within the task: %v", err)
	}
	if err = d.SubmitFindingValidation(ctx, f.ID, value, nil); err != nil {
		t.Fatalf("identical concurrent resubmission should be a no-op: %v", err)
	}
	changed := value
	changed.Observed = "something else"
	if err = d.SubmitFindingValidation(ctx, f.ID, changed, nil); !errors.Is(err, ErrVerificationConflict) {
		t.Fatalf("changed stale submission must conflict: %v", err)
	}
}

func TestSubmitFindingValidationStaticAllowsCombinedExecution(t *testing.T) {
	d, task, ids := caseTestDB(t)
	f, err := d.GetFinding(ids[1])
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("combined-%d", task.ID)
	validationTestCommand(t, d.Exploration(task.ExplorationID), key, "curl normal; curl exploit")
	refs := []ValidationRef{{Kind: "command", ID: key, Role: "baseline"}, {Kind: "command", ID: key, Role: "proof"}}
	if err = d.SubmitFindingValidation(context.Background(), f.ID, validationTestValue(f, "live", refs...), nil); err == nil || !strings.Contains(err.Error(), "mode=static") {
		t.Fatalf("live must still require two distinct executions: %v", err)
	}
	if err = d.SubmitFindingValidation(context.Background(), f.ID, validationTestValue(f, "static", refs...), nil); err != nil {
		t.Fatalf("static should accept one combined execution: %v", err)
	}
}

func TestValidateFindingValidationGuidance(t *testing.T) {
	f := &DBFinding{VulnClass: "IDOR", Severity: "high"}
	supporting := validationTestValue(f, "live", ValidationRef{Kind: "command", ID: "1", Role: "supporting"}, ValidationRef{Kind: "command", ID: "2", Role: "supporting"})
	if err := ValidateFindingValidation(supporting); err == nil || !strings.Contains(err.Error(), "role 必须为 proof") {
		t.Fatalf("supporting-only should ask for proof: %v", err)
	}
	dup := validationTestValue(f, "static", ValidationRef{Kind: "command", ID: "1", Role: "proof"}, ValidationRef{Kind: "command", ID: "1", Role: "proof"})
	if err := ValidateFindingValidation(dup); err == nil {
		t.Fatal("same record with the same role twice must be rejected")
	}
	noBaseline := validationTestValue(f, "live", ValidationRef{Kind: "command", ID: "1", Role: "supporting"}, ValidationRef{Kind: "command", ID: "2", Role: "proof"})
	if err := ValidateFindingValidation(noBaseline); err == nil || !strings.Contains(err.Error(), "role=baseline") {
		t.Fatalf("live without baseline should explain baseline: %v", err)
	}
	missing := validationTestValue(f, "live", ValidationRef{Kind: "command", ID: "1", Role: "baseline"}, ValidationRef{Kind: "command", ID: "2", Role: "proof"})
	missing.Checks = map[string]bool{}
	err := ValidateFindingValidation(missing)
	if err == nil {
		t.Fatal("missing checks must be rejected")
	}
	for _, key := range verificationChecks[missing.Category] {
		if !strings.Contains(err.Error(), key) {
			t.Fatalf("missing check %s not listed in %v", key, err)
		}
	}
}

func TestSubmitFindingValidationLiveRejectsOneExecutionUnderTwoIDs(t *testing.T) {
	d, task, ids := caseTestDB(t)
	f, err := d.GetFinding(ids[2])
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("alias-%d", task.ID)
	validationTestCommand(t, d.Exploration(task.ExplorationID), key, "curl normal; curl exploit")
	validationTestDigests(t, d, task, []InvestigationEvidence{{ID: "ev_ddddddddddddddddddd4", Tool: "Bash", ToolUseID: key}})
	var activityID int64
	if err = d.QueryRow(`SELECT id FROM activity WHERE exploration_id=$1 AND tool_use_id=$2 AND kind='tool_use'`, task.ExplorationID, key).Scan(&activityID); err != nil {
		t.Fatal(err)
	}
	for _, other := range []string{key, fmt.Sprint(activityID)} {
		value := validationTestValue(f, "live", ValidationRef{Kind: "command", ID: "ev_ddddddddddddddddddd4", Role: "baseline"}, ValidationRef{Kind: "command", ID: other, Role: "proof"})
		if err = d.SubmitFindingValidation(context.Background(), f.ID, value, nil); err == nil || !strings.Contains(err.Error(), "mode=static") {
			t.Fatalf("live baseline and proof resolving to one execution (%s) must be rejected: %v", other, err)
		}
	}
}

func TestSubmitFindingValidationStaleRetryConflicts(t *testing.T) {
	d, task, ids := caseTestDB(t)
	ctx := context.Background()
	f, err := d.GetFinding(ids[3])
	if err != nil {
		t.Fatal(err)
	}
	key := fmt.Sprintf("stale-%d", task.ID)
	store := d.Exploration(task.ExplorationID)
	validationTestCommand(t, store, key+"-b", "curl normal")
	validationTestCommand(t, store, key+"-p", "curl exploit")
	value := validationTestValue(f, "live", ValidationRef{Kind: "command", ID: key + "-b", Role: "baseline"}, ValidationRef{Kind: "command", ID: key + "-p", Role: "proof"})
	if err = d.SubmitFindingValidation(ctx, f.ID, value, nil); err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, f.ID); err != nil {
		t.Fatal(err)
	}
	if err = d.SubmitFindingValidation(ctx, f.ID, value, nil); !errors.Is(err, ErrVerificationConflict) {
		t.Fatalf("retry after evidence changed must conflict: %v", err)
	}
}

func TestSubmitFindingValidationDigestPrefersNewestExecution(t *testing.T) {
	d, task, ids := caseTestDB(t)
	f, err := d.GetFinding(ids[0])
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	key := fmt.Sprintf("rerun-%d", task.ID)
	validationTestCommand(t, store, key+"-old", "curl exploit")
	validationTestCommand(t, store, key+"-new", "curl exploit")
	validationTestCommand(t, store, key+"-base", "curl normal")
	if _, err = d.Exec(`UPDATE activity SET created_at=now()-interval '100 hours' WHERE exploration_id=$1 AND tool_use_id=$2`, task.ExplorationID, key+"-old"); err != nil {
		t.Fatal(err)
	}
	validationTestDigests(t, d, task, []InvestigationEvidence{{ID: "ev_eeeeeeeeeeeeeeeeeee5", Tool: "Bash", ToolUseID: key + "-new"}})
	validationTestDigests(t, d, task, []InvestigationEvidence{{ID: "ev_eeeeeeeeeeeeeeeeeee5", Tool: "Bash", ToolUseID: key + "-old"}})
	value := validationTestValue(f, "live", ValidationRef{Kind: "command", ID: key + "-base", Role: "baseline"}, ValidationRef{Kind: "command", ID: "ev_eeeeeeeeeeeeeeeeeee5", Role: "proof"})
	if err = d.SubmitFindingValidation(context.Background(), f.ID, value, nil); err != nil {
		t.Fatalf("shared digest should resolve to the newest execution: %v", err)
	}
}
