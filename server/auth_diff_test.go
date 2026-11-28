package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"lansu/db"
	authstate "lansu/identity"
)

func TestAuthDiffReadonlyMatrixAndBlackboardWriteback(t *testing.T) {
	// Target HTTP fixture with 5 representative authorization scenarios:
	//  1. /api/me                 -> identity verification probe (distinct user_a / user_b, 401 anon)
	//  2. /api/orders/10042       -> REAL IDOR (returns user_a's private order to BOTH user_a and user_b; blocks anon 401)
	//  3. /api/internal/users     -> REAL UNAUTH ACCESS (returns sensitive user list to everyone incl. anon)
	//  4. /api/me/private         -> PROPERLY BLOCKED (only user_a sees own secret; user_b gets 403; anon gets 401)
	//  5. /api/public/banner      -> PUBLIC BENIGN (tiny identical public payload; must NOT alarm as IDOR)
	//  6. /api/signed/detail?id=1&sign=deadbeef -> SIGNED ENDPOINT (must skip as signature_required)
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/me":
			switch auth {
			case "Bearer secret_token_user_a_9999":
				_, _ = w.Write([]byte(`{"user":{"id":"user_a","role":"user"}}`))
			case "Bearer secret_token_user_b_8888":
				_, _ = w.Write([]byte(`{"user":{"id":"user_b","role":"user"}}`))
			default:
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			}
		case "/api/orders/10042":
			if auth == "" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				return
			}
			// Bug: forgets to check order.owner == current_user!
			_, _ = w.Write([]byte(`{"order_id":10042,"owner":"user_a","email":"alice@corp.local","phone":"13800001111","amount":9800,"timestamp":"2026-11-28T18:00:00Z"}`))
		case "/api/internal/users":
			// Bug: missing auth middleware completely!
			_, _ = w.Write([]byte(`{"users":[{"user_id":1,"email":"admin@corp.local","phone":"13900002222","role":"admin"},{"user_id":2,"email":"ops@corp.local"}]}`))
		case "/api/me/private":
			switch auth {
			case "Bearer secret_token_user_a_9999":
				_, _ = w.Write([]byte(`{"account":"user_a","balance":50000,"private_note":"alice-only"}`))
			case "Bearer secret_token_user_b_8888":
				w.WriteHeader(403)
				_, _ = w.Write([]byte(`{"error":"forbidden"}`))
			default:
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			}
		case "/api/public/banner":
			_, _ = w.Write([]byte(`{"banner":"welcome"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer targetSrv.Close()

	srv, _, _ := managedTaskFixture(t)
	srv.identityHTTPClient = targetSrv.Client()
	srv.jwtKey = []byte("test-auth-diff-jwt-secret-32bytes")

	task, err := srv.m.CreateTaskWithOptions("Auth Diff Target", "Detect IDOR & Unauth APIs", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var taskID int64
	fmt.Sscanf(task.ID, "%d", &taskID)

	store := srv.identityStore()
	ctx := context.Background()

	// Import and verify User A & User B via LANSU's sealed DPAPI/AES-GCM store.
	profA, err := store.Import(ctx, taskID, authstate.Import{
		Label:  "账号A",
		Origin: targetSrv.URL,
		Probe: authstate.Probe{
			URL:             targetSrv.URL + "/api/me",
			SubjectPath:     "user.id",
			ExpectedSubject: "user_a",
			RolePath:        "user.role",
			ExpectedRole:    "user",
		},
		Credentials: authstate.Credentials{
			Headers: map[string]string{"Authorization": "Bearer secret_token_user_a_9999"},
		},
	})
	if err != nil {
		t.Fatalf("import A: %v", err)
	}
	profA, err = store.Verify(ctx, taskID, profA.ID)
	if err != nil || profA.State != "verified" {
		t.Fatalf("verify A failed: state=%s err=%v reason=%s", profA.State, err, profA.Reason)
	}

	profB, err := store.Import(ctx, taskID, authstate.Import{
		Label:  "账号B",
		Origin: targetSrv.URL,
		Probe: authstate.Probe{
			URL:             targetSrv.URL + "/api/me",
			SubjectPath:     "user.id",
			ExpectedSubject: "user_b",
			RolePath:        "user.role",
			ExpectedRole:    "user",
		},
		Credentials: authstate.Credentials{
			Headers: map[string]string{"Authorization": "Bearer secret_token_user_b_8888"},
		},
	})
	if err != nil {
		t.Fatalf("import B: %v", err)
	}
	profB, err = store.Verify(ctx, taskID, profB.ID)
	if err != nil || profB.State != "verified" {
		t.Fatalf("verify B failed: state=%s err=%v reason=%s", profB.State, err, profB.Reason)
	}

	// Run POST /api/tasks/{id}/auth/diff through real HTTP API handler.
	tok, err := signJWT(srv.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	reqBody, _ := json.Marshal(map[string]any{
		"baseline_profile_id": profA.ID,
		"compare_profile_ids": []string{profB.ID},
		"include_anonymous":   true,
		"write_facts":         true,
		"urls": []string{
			targetSrv.URL + "/api/orders/10042",
			targetSrv.URL + "/api/internal/users",
			targetSrv.URL + "/api/me/private",
			targetSrv.URL + "/api/public/banner",
			targetSrv.URL + "/api/signed/detail?id=1&sign=deadbeef",
			targetSrv.URL + "/api/orders/delete?id=10042",
		},
	})
	httpReq := httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%s/auth/diff", task.ID), bytes.NewReader(reqBody))
	httpReq.Header.Set("Authorization", "Bearer "+tok)
	httpReq.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, httpReq)
	if rr.Code != 200 {
		t.Fatalf("POST auth/diff status=%d body=%s", rr.Code, rr.Body.String())
	}

	// Ensure zero plaintext credentials leaked anywhere in JSON response.
	if bytes.Contains(rr.Body.Bytes(), []byte("secret_token_user_a_9999")) || bytes.Contains(rr.Body.Bytes(), []byte("secret_token_user_b_8888")) {
		t.Fatalf("credential token leaked in auth diff response!")
	}

	var report AuthDiffRunReport
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.AnomaliesCount != 2 {
		t.Fatalf("expected exactly 2 anomalies (IDOR + Unauth), got %d: %+v", report.AnomaliesCount, report.Results)
	}
	if report.SignatureSkipped != 1 {
		t.Fatalf("expected 1 signature_required skipped, got %d", report.SignatureSkipped)
	}
	if len(report.FactsWritten) != 2 {
		t.Fatalf("expected 2 inferred facts written to blackboard, got %v", report.FactsWritten)
	}

	byURL := map[string]AuthDiffEndpointResult{}
	for _, item := range report.Results {
		byURL[item.URL] = item
	}
	if got := byURL[targetSrv.URL+"/api/orders/10042"].Verdict; got != "idor_suspected" {
		t.Fatalf("expected /api/orders/10042 -> idor_suspected, got %s", got)
	}
	if got := byURL[targetSrv.URL+"/api/internal/users"].Verdict; got != "unauth_access" {
		t.Fatalf("expected /api/internal/users -> unauth_access, got %s", got)
	}
	if got := byURL[targetSrv.URL+"/api/me/private"].Verdict; got != "properly_blocked" {
		t.Fatalf("expected /api/me/private -> properly_blocked, got %s", got)
	}
	if got := byURL[targetSrv.URL+"/api/public/banner"].Verdict; got != "public_or_identical" {
		t.Fatalf("expected /api/public/banner -> public_or_identical, got %s", got)
	}
	if got := byURL[targetSrv.URL+"/api/signed/detail?id=1&sign=deadbeef"].Verdict; got != "signature_required" {
		t.Fatalf("expected signed endpoint -> signature_required, got %s", got)
	}
	if got := byURL[targetSrv.URL+"/api/orders/delete?id=10042"].Verdict; got != "skipped" {
		t.Fatalf("expected unsafe delete path -> skipped, got %s", got)
	}

	// Verify both facts exist on the task exploration blackboard with confidence=inferred.
	facts, err := task.Store.ListByKind(db.KindFact, 20)
	if err != nil {
		t.Fatal(err)
	}
	inferredAuthFacts := 0
	for _, f := range facts {
		var p map[string]any
		_ = json.Unmarshal(f.Payload, &p)
		if p["confidence"] == "inferred" && p["auth_diff_verdict"] != nil {
			inferredAuthFacts++
		}
	}
	if inferredAuthFacts != 2 {
		t.Fatalf("expected 2 auth_diff inferred facts in exploration_nodes, got %d", inferredAuthFacts)
	}
}
