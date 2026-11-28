package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http/httptest"
	"testing"

	"lansu/agent"
	"lansu/db"
)

func TestOnlineReflexionLATSPruningAndBootstrap(t *testing.T) {
	srv, _, _ := managedTaskFixture(t)
	task, err := srv.m.CreateTaskWithOptions("Reflexion test target", "Find IDOR on orders", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	srv.jwtKey = []byte("test-reflexion-jwt-secret-32bytes")
	h := srv.Handler()
	tok, err := signJWT(srv.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	doReq := func(method, path string, body any) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		if body != nil {
			if err := json.NewEncoder(&buf).Encode(body); err != nil {
				t.Fatal(err)
			}
		}
		req := httptest.NewRequest(method, path, &buf)
		req.Header.Set("Authorization", "Bearer "+tok)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		rr := httptest.NewRecorder()
		h.ServeHTTP(rr, req)
		return rr
	}

	originID, err := task.Store.OriginFactID()
	if err != nil || originID <= 0 {
		t.Fatalf("origin fact missing: id=%d err=%v", originID, err)
	}

	// Build two branches under origin:
	// Branch A (stalled): a1(exhausted) -> factA1 -> a2(blocked) -> factA2 -> a3(exhausted) + open sibling aOpen(priority 7)
	a1, err := task.Store.AddIntent(map[string]any{"summary": "Branch A SQLi probe"}, 7, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.Link(originID, db.RelDerivedFrom, a1)
	_ = task.Store.SetIntentState(a1, "exhausted")

	factA1, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "WAF blocked union select"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.Link(a1, db.RelYields, factA1)

	a2, err := task.Store.AddIntent(map[string]any{"summary": "Branch A bypass attempt"}, 7, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.Link(factA1, db.RelDerivedFrom, a2)
	_ = task.Store.SetIntentState(a2, "blocked")

	a3, err := task.Store.AddIntent(map[string]any{"summary": "Branch A third attempt"}, 7, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.Link(factA1, db.RelDerivedFrom, a3)
	_ = task.Store.SetIntentState(a3, "exhausted")

	aOpen, err := task.Store.AddIntent(map[string]any{"summary": "Branch A queued open"}, 7, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.Link(factA1, db.RelDerivedFrom, aOpen)

	// Branch B (winning): b1(done) -> findingB1 -> bOpen(priority 5)
	b1, err := task.Store.AddIntent(map[string]any{"summary": "Branch B IDOR check"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.Link(originID, db.RelDerivedFrom, b1)
	_ = task.Store.SetIntentState(b1, "done")

	findingNodeID, err := task.Store.AddNode(db.KindFinding, map[string]any{"summary": "IDOR on /api/orders/{id}"}, 0, "candidate", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.Link(b1, db.RelYields, findingNodeID)

	bOpen, err := task.Store.AddIntent(map[string]any{"summary": "Branch B follow-up exploit"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.Link(findingNodeID, db.RelDerivedFrom, bOpen)

	// 1. Trigger afterWorkerIntentSettled on a3 (exhausted with WAF error):
	//    must auto-record waf_blocked reflection AND apply LATS demotion to aOpen + boost to bOpen.
	a3Node, _ := task.Store.GetNode(a3)
	srv.engine.afterWorkerIntentSettled(task, a3Node, "exhausted", agent.WriteCounts{}, errors.New("403 Forbidden by Cloudflare WAF"))

	// Check frontier ordering: bOpen (boosted 5->7) MUST now outrank aOpen (demoted 7->3)!
	fr, err := task.Store.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr) < 2 {
		t.Fatalf("expected 2 open intents, got %d", len(fr))
	}
	if fr[0].ID != bOpen || fr[0].Priority != 7 {
		t.Fatalf("expected winning branch bOpen(#%d, pri=7) first, got #%d pri=%d", bOpen, fr[0].ID, fr[0].Priority)
	}
	if fr[1].ID != aOpen || fr[1].Priority != 3 {
		t.Fatalf("expected stalled branch aOpen(#%d, pri=3) second, got #%d pri=%d", aOpen, fr[1].ID, fr[1].Priority)
	}

	// Idempotency: running ApplyBranchPruning a second time must not demote/boost again.
	second, err := task.Store.ApplyBranchPruning(3)
	if err != nil {
		t.Fatal(err)
	}
	if len(second) != 0 {
		t.Fatalf("expected idempotent pruning (0 adjustments on re-run), got %+v", second)
	}

	// 2. Verify deduplication of identical reflection + API CRUD.
	rr := doReq("GET", fmt.Sprintf("/api/tasks/%s/reflections", task.ID), nil)
	if rr.Code != 200 {
		t.Fatalf("GET reflections status=%d body=%s", rr.Code, rr.Body.String())
	}
	var listResp struct {
		Reflections  []db.Reflection              `json:"reflections"`
		BranchHealth []db.BranchHealth            `json:"branch_health"`
		Strategy     db.ExplorationStrategyConfig `json:"strategy"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &listResp); err != nil {
		t.Fatal(err)
	}
	if len(listResp.Reflections) == 0 || listResp.Reflections[0].Category != "waf_blocked" {
		t.Fatalf("expected auto waf_blocked reflection, got %+v", listResp.Reflections)
	}
	if listResp.Reflections[0].BranchRootID == nil || *listResp.Reflections[0].BranchRootID != a1 {
		t.Fatalf("expected branch_root_id=%d, got %+v", a1, listResp.Reflections[0].BranchRootID)
	}

	// Post a human reflection twice with same (category, target, failed_action) -> deduplicated hit_count=2
	humanPayload := map[string]any{
		"category":      "dead_end",
		"target":        "/api/legacy",
		"failed_action": "GET /api/legacy/export",
		"root_cause":    "静态维护页，无后端逻辑",
		"next_strategy": "转向 /api/v2/export",
		"severity":      "medium",
	}
	rr1 := doReq("POST", fmt.Sprintf("/api/tasks/%s/reflections", task.ID), humanPayload)
	if rr1.Code != 201 {
		t.Fatalf("POST reflection 1 status=%d body=%s", rr1.Code, rr1.Body.String())
	}
	rr2 := doReq("POST", fmt.Sprintf("/api/tasks/%s/reflections", task.ID), humanPayload)
	if rr2.Code != 201 {
		t.Fatalf("POST reflection 2 status=%d body=%s", rr2.Code, rr2.Body.String())
	}
	var createResp2 struct {
		ID           int64         `json:"id"`
		Deduplicated bool          `json:"deduplicated"`
		Reflection   db.Reflection `json:"reflection"`
	}
	if err := json.Unmarshal(rr2.Body.Bytes(), &createResp2); err != nil {
		t.Fatal(err)
	}
	if !createResp2.Deduplicated || createResp2.Reflection.HitCount != 2 {
		t.Fatalf("expected deduplicated hit_count=2, got %+v", createResp2)
	}

	// Toggle active=false via PATCH
	rrPatch := doReq("PATCH", fmt.Sprintf("/api/tasks/%s/reflections/%d", task.ID, createResp2.ID), map[string]any{"active": false})
	if rrPatch.Code != 200 {
		t.Fatalf("PATCH reflection status=%d body=%s", rrPatch.Code, rrPatch.Body.String())
	}

	// 3. Verify Retester false_positive automatically writes high-severity reflection.
	var taskIDInt int64
	fmt.Sscanf(task.ID, "%d", &taskIDInt)
	standaloneID, err := task.Store.AddStandaloneFinding(taskIDInt, findingNodeID, "access_control", "Fake IDOR", "high", "Returned public item", "evidence", "worker-1", nil)
	if err != nil {
		t.Fatal(err)
	}
	srv.onFindingVerificationOutcome(context.Background(), standaloneID, "false_positive", "retester:99")
	refsAfterFP, err := task.Store.ListReflections(true, 20)
	if err != nil {
		t.Fatal(err)
	}
	foundFP := false
	for _, r := range refsAfterFP {
		if r.Category == "false_positive" && r.Source == "retester" && r.FindingID != nil && *r.FindingID == standaloneID {
			foundFP = true
			break
		}
	}
	if !foundFP {
		t.Fatalf("expected false_positive reflection from retester for finding #%d, got %+v", standaloneID, refsAfterFP)
	}

	// 4. Verify Exploration Strategy settings + Bootstrap fast-path seeding.
	rrPut := doReq("PUT", "/api/settings/exploration-strategy", map[string]any{
		"bootstrap_fast_path":            true,
		"branch_stall_limit":             4,
		"auto_reflect_on_failure":        true,
		"auto_reflect_on_false_positive": true,
	})
	if rrPut.Code != 200 {
		t.Fatalf("PUT exploration-strategy status=%d body=%s", rrPut.Code, rrPut.Body.String())
	}
	if got := srv.explorationStrategy(); !got.BootstrapFastPath || got.BranchStallLimit != 4 {
		t.Fatalf("unexpected persisted strategy: %+v", got)
	}

	// Seed a bounded Bootstrap intent directly and verify payload contract.
	srv.seedBootstrapIntent(task)
	fr2, err := task.Store.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	foundBootstrap := false
	for _, in := range fr2 {
		var p map[string]any
		_ = json.Unmarshal(in.Payload, &p)
		if b, _ := p["bootstrap"].(bool); b && in.Priority == 9 && in.Origin == "bootstrap" {
			foundBootstrap = true
			break
		}
	}
	if !foundBootstrap {
		t.Fatalf("expected priority=9 bootstrap intent in frontier, got %+v", fr2)
	}
}
