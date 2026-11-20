package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/db"
	"os"
	"strconv"
	"testing"
)

func verificationExecution(t *testing.T, s *Server, exp int64, key, tool, output string) string {
	t.Helper()
	store := s.m.pg.Exploration(exp)
	id, err := store.AppendActivity(db.Activity{Worker: "worker-verify", Kind: "tool_use", Tool: tool, ToolUseID: key, Detail: "local verification fixture " + key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = store.AppendActivity(db.Activity{Worker: "worker-verify", Kind: "tool_result", Tool: tool, ToolUseID: key, Detail: output}); err != nil {
		t.Fatal(err)
	}
	return strconv.FormatInt(id, 10)
}
func verificationInput(baseline, proof string) db.FindingValidation {
	return db.FindingValidation{Category: "other", Mode: "live", Target: "http://fixture.local/item", Identity: "anonymous", Preconditions: "local fixture", Expected: "normal control", Observed: "distinct verified boundary violation", Impact: "local fixture effect", Severity: "low", SeverityReason: "limited verified impact", Checks: map[string]bool{"security_boundary_violated": true}, Evidence: []db.ValidationRef{{Kind: "command", ID: baseline, Role: "baseline"}, {Kind: "command", ID: proof, Role: "proof"}}}
}
func TestFindingVerificationCandidateGateAndIndependentReview(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, request := trafficEvidenceServer(t)
	ctx := context.Background()
	f, err := s.m.pg.GetFinding(record.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	if f.VerificationState != "candidate" {
		t.Fatal("unverified report treated as confirmed")
	}
	var events int
	s.m.pg.QueryRow("SELECT count(*) FROM notification_events WHERE finding_id=$1", f.ID).Scan(&events)
	if events != 0 {
		t.Fatal("candidate sent notification")
	}
	if _, _, _, err = s.m.pg.SetFindingStatusWithNotify(ctx, f.ID, db.FindingConfirmed); err == nil {
		t.Fatal("triage bypassed confirmation gate")
	}
	task, err := s.m.pg.GetTask(*f.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	baseline := verificationExecution(t, s, task.ExplorationID, "baseline-fixture", "Bash", "normal")
	proof := verificationExecution(t, s, task.ExplorationID, "proof-fixture", "Bash", "proof")
	validation := verificationInput(baseline, "999999999")
	if err = s.submitFindingValidation(ctx, f.ID, validation); err == nil {
		t.Fatal("invented command accepted")
	}
	other, err := s.m.pg.CreateTask("other verification task", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.m.pg.DeleteTask(other.ID)
	crossTask := verificationExecution(t, s, other.ExplorationID, "foreign-proof", "Bash", "other task")
	validation = verificationInput(baseline, crossTask)
	if err = s.submitFindingValidation(ctx, f.ID, validation); err == nil {
		t.Fatal("foreign execution accepted")
	}
	validation = verificationInput(baseline, proof)
	if err = s.submitFindingValidation(ctx, f.ID, validation); err != nil {
		t.Fatal(err)
	}
	value, err := s.m.pg.FindingVerification(ctx, f.ID)
	if err != nil || value.State != "evidence_ready" || len(value.Snapshots) != 2 {
		t.Fatal(value.State, err)
	}
	if err = s.m.pg.ReviewFindingVerification(ctx, f.ID, 0, "human", "confirmed", "checked", "checked normal response"); err == nil {
		t.Fatal("stale version approved")
	}
	conv, err := s.m.pg.CreateConversation("retester", "independent fixture", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.m.pg.Exec("UPDATE finding_review_queue SET state='running',conversation_id=$2 WHERE finding_id=$1", f.ID, conv.ID)
	actor := fmt.Sprintf("retester:%d", conv.ID)
	if err = s.m.pg.ReviewFindingVerification(ctx, f.ID, value.Version, actor, "confirmed", "actual proof reviewed", "normal control rules out expected behavior"); err == nil {
		t.Fatal("reviewer approved without reading originals")
	}
	for i, snapshot := range value.Snapshots {
		total := len(snapshot.Content)
		end := total
		if i == 1 {
			end = total / 2
		}
		if err = s.m.pg.MarkValidationEvidenceRead(ctx, f.ID, value.Version, conv.ID, i, 0, end, total); err != nil {
			t.Fatal(err)
		}
	}
	if err = s.m.pg.ReviewFindingVerification(ctx, f.ID, value.Version, actor, "confirmed", "read partial", "checked"); err == nil {
		t.Fatal("partial proof read bypassed review gate")
	}
	total := len(value.Snapshots[1].Content)
	if err = s.m.pg.MarkValidationEvidenceRead(ctx, f.ID, value.Version, conv.ID, 1, total/2, total, total); err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.ReviewFindingVerification(ctx, f.ID, value.Version, actor, "confirmed", "actual proof reviewed", "normal control rules out expected behavior"); err != nil {
		t.Fatal(err)
	}
	f, _ = s.m.pg.GetFinding(f.ID)
	if f.VerificationState != "confirmed" {
		t.Fatal("independent review not applied")
	}
	s.m.pg.QueryRow("SELECT count(*) FROM notification_events WHERE finding_id=$1 AND kind='finding_created'", f.ID).Scan(&events)
	if events != 1 {
		t.Fatal("confirmation notification not emitted once", events)
	}
	cursor, err := s.m.pg.NewFindingsSince(0)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range cursor {
		if e.NodeID == *f.NodeID {
			found = true
			if e.CursorID <= 0 {
				t.Fatal("confirmation cursor missing")
			}
		}
	}
	if !found {
		t.Fatal("confirmed event lost after candidate creation")
	}
	if err = s.m.pg.ReviewFindingVerification(ctx, f.ID, value.Version, "human", "confirmed", "same evidence", "checked baseline"); err == nil {
		t.Fatal("already confirmed candidate approved again")
	}
	response := request("GET", fmt.Sprintf("/api/exploration/findings/%d/verification", f.ID), "")
	if response.Code != 200 {
		t.Fatal(response.Code, response.Body.String())
	}
	var body map[string]any
	json.Unmarshal(response.Body.Bytes(), &body)
	if body["state"] != "confirmed" {
		t.Fatal("API verification state mismatch")
	}
}
func TestFindingVerificationFalsePositiveRuleAndStaticEvidence(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	f, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*f.TaskID)
	base := verificationExecution(t, s, task.ExplorationID, "rule-base", "Bash", "normal")
	proof := verificationExecution(t, s, task.ExplorationID, "rule-proof", "Bash", "intended public content")
	input := verificationInput(base, proof)
	input.Checks["security_boundary_violated"] = false
	if err := s.submitFindingValidation(ctx, f.ID, input); err == nil {
		t.Fatal("unmet category checks accepted")
	}
	input.Checks["security_boundary_violated"] = true
	if err := s.submitFindingValidation(ctx, f.ID, input); err != nil {
		t.Fatal(err)
	}
	state, _ := s.m.pg.FindingVerification(ctx, f.ID)
	if err := s.m.pg.ReviewFindingVerification(ctx, f.ID, state.Version, "human", "false_positive", "content intentionally public", "no restricted data or unauthorized effect"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.pg.AddFindingSuppression(ctx, f.ID, state.Version, "same expected public response", 7); err != nil {
		t.Fatal(err)
	}
	input.Version = state.Version
	if err := s.submitFindingValidation(ctx, f.ID, input); err != nil {
		t.Fatal(err)
	}
	state, _ = s.m.pg.FindingVerification(ctx, f.ID)
	if state.State != "suppressed" {
		t.Fatal("exact scoped rule did not apply", state.State)
	}
	input.Version = state.Version
	input.Target = "http://different-fixture.local/item"
	if err := s.submitFindingValidation(ctx, f.ID, input); err != nil {
		t.Fatal(err)
	}
	state, _ = s.m.pg.FindingVerification(ctx, f.ID)
	if state.State != "evidence_ready" {
		t.Fatal("rule expanded to another target")
	}
	input.Target = "http://fixture.local/item"
	s.m.pg.Exec("UPDATE finding_suppressions SET expires_at=now()-interval '1 second' WHERE finding_id=$1", f.ID)
	input.Version = state.Version
	if err := s.submitFindingValidation(ctx, f.ID, input); err != nil {
		t.Fatal(err)
	}
	state, _ = s.m.pg.FindingVerification(ctx, f.ID)
	if state.State != "evidence_ready" {
		t.Fatal("expired rule continued to suppress")
	}
	staticID := verificationExecution(t, s, task.ExplorationID, "static-proof", "android_get_class", "hard-coded URL")
	input.Version = state.Version
	input.Evidence[1].ID = staticID
	if err := s.submitFindingValidation(ctx, f.ID, input); err == nil {
		t.Fatal("APK static result became live proof")
	}
	input.Mode = "static"
	if err := s.submitFindingValidation(ctx, f.ID, input); err != nil {
		t.Fatal(err)
	}
	state, _ = s.m.pg.FindingVerification(ctx, f.ID)
	if state.State != "candidate" {
		t.Fatal("static evidence escalated")
	}
	if err := s.m.pg.ReviewFindingVerification(ctx, f.ID, state.Version, "human", "confirmed", "looks vulnerable", "no alternatives"); err == nil {
		t.Fatal("static-only lead confirmed")
	}
}
