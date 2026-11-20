package db

import (
	"context"
	"fmt"
	"strconv"
	"testing"
)

func confirmNotificationFixture(t *testing.T, d *DB, id int64) {
	t.Helper()
	ctx := context.Background()
	f, err := d.GetFinding(id)
	if err != nil {
		t.Fatal(err)
	}
	task, err := d.GetTask(*f.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	store := d.Exploration(task.ExplorationID)
	refs := []ValidationRef{}
	for _, role := range []string{"baseline", "proof"} {
		key := fmt.Sprintf("notify-fixture-%d-%s", id, role)
		commandID, err := store.AppendActivity(Activity{Worker: "test-verifier", Kind: "tool_use", Tool: "Bash", ToolUseID: key, Detail: "local fixture execution " + role})
		if err != nil {
			t.Fatal(err)
		}
		if _, err = store.AppendActivity(Activity{Worker: "test-verifier", Kind: "tool_result", Tool: "Bash", ToolUseID: key, Detail: "known fixture " + role}); err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ValidationRef{Kind: "command", ID: strconv.FormatInt(commandID, 10), Role: role})
	}
	category := verificationCategory(f.VulnClass)
	if category == "" {
		category = "other"
	}
	checks := map[string]bool{}
	for _, key := range verificationChecks[category] {
		checks[key] = true
	}
	value := FindingValidation{Category: category, Mode: "live", Target: "fixture.local", Identity: "fixture identity", Preconditions: "local fixture", Expected: "control", Observed: "proof", Impact: "fixture impact", Severity: f.Severity, SeverityReason: "fixture rated impact", Checks: checks, Evidence: refs}
	if err = d.SubmitFindingValidation(ctx, id, value, nil); err != nil {
		t.Fatal(err)
	}
	if err = d.ReviewFindingVerification(ctx, id, 1, "human", "confirmed", "known positive notification fixture", "control and proof are distinct local fixtures"); err != nil {
		t.Fatal(err)
	}
}
