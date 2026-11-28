package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"lansu/db"
	"lansu/traffic"
)

func TestDefenseGuardBackoffGranularityAndReflectionBroadcast(t *testing.T) {
	srv, _, _ := managedTaskFixture(t)
	srv.jwtKey = []byte("test-defense-guard-jwt-32bytes")
	srv.initDefenseGuard()

	task, err := srv.m.CreateTaskWithOptions("Defense Guard Target", "Test polite backoff & lockout protection", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var taskID int64
	fmt.Sscanf(task.ID, "%d", &taskID)

	// 1. Observe HTTP 429 with Retry-After=5s on api.target.test -> host-level cooldown + reflection broadcast.
	srv.defenseGuard.Observe(traffic.RecordEvent{
		Host:         "api.target.test",
		URL:          "https://api.target.test/v1/items",
		Method:       "GET",
		Status:       http.StatusTooManyRequests,
		RetryAfter:   5 * time.Second,
		RespExcerpt:  "Too Many Requests - rate limit exceeded",
		IdentityHash: "anonymous",
		TaskID:       taskID,
		ObservedAt:   time.Now(),
	})

	if rem := srv.defenseGuard.HostCooldownRemaining("api.target.test"); rem <= 2*time.Second || rem > 6*time.Second {
		t.Fatalf("expected ~5s host cooldown from Retry-After, got %v", rem)
	}

	// Verify deduplicated waf_blocked reflection was written to task_reflections
	refs, err := task.Store.ListReflections(true, 10)
	if err != nil || len(refs) != 1 {
		t.Fatalf("expected 1 reflection on task blackboard, got len=%d err=%v", len(refs), err)
	}
	if refs[0].Category != "waf_blocked" || refs[0].Source != "system" || refs[0].Target != "api.target.test" {
		t.Fatalf("unexpected reflection: %+v", refs[0])
	}

	// 2. Identity-scoped block test on portal.target.test:
	//    id-bbb22222 gets 200 OK while id-aaa11111 hits 3x 403 Cloudflare blocks -> must classify granularity="identity"
	//    (protecting id-aaa11111 from account lockout without cooling down the entire host).
	srv.defenseGuard.Observe(traffic.RecordEvent{
		Host:         "portal.target.test",
		URL:          "https://portal.target.test/me",
		Method:       "GET",
		Status:       http.StatusOK,
		IdentityHash: "id-bbb22222",
		TaskID:       taskID,
		ObservedAt:   time.Now(),
	})
	for i := 0; i < 3; i++ {
		srv.defenseGuard.Observe(traffic.RecordEvent{
			Host:         "portal.target.test",
			URL:          "https://portal.target.test/admin",
			Method:       "GET",
			Status:       http.StatusForbidden,
			RespHeaders:  map[string]string{"cf-ray": "8899aabbcc-SJC", "server": "cloudflare"},
			RespExcerpt:  "Attention Required! | Cloudflare",
			IdentityHash: "id-aaa11111",
			TaskID:       taskID,
			ObservedAt:   time.Now(),
		})
	}
	if rem := srv.defenseGuard.HostCooldownRemaining("portal.target.test"); rem != 0 {
		t.Fatalf("identity-scoped lockout should not cool down whole host, got %v", rem)
	}

	// 3. Verify GET /api/tasks/{id}/defense-status telemetry API
	tok, err := signJWT(srv.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	h := srv.Handler()
	req := httptest.NewRequest(http.MethodGet, fmt.Sprintf("/api/tasks/%s/defense-status", task.ID), nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)
	if rr.Code != http.StatusOK {
		t.Fatalf("GET defense-status status=%d body=%s", rr.Code, rr.Body.String())
	}

	var resp struct {
		Hosts []DefenseHostSnapshot `json:"hosts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &resp); err != nil {
		t.Fatal(err)
	}
	byHost := map[string]DefenseHostSnapshot{}
	for _, s := range resp.Hosts {
		byHost[s.Host] = s
	}
	if byHost["api.target.test"].State != "cooling_down" || byHost["api.target.test"].Granularity != "host" {
		t.Fatalf("unexpected api.target.test snapshot: %+v", byHost["api.target.test"])
	}
	if byHost["portal.target.test"].State != "identity_locked" ||
		byHost["portal.target.test"].Granularity != "identity" ||
		byHost["portal.target.test"].VendorHint != "cloudflare" ||
		len(byHost["portal.target.test"].PausedIdentityTags) != 1 ||
		byHost["portal.target.test"].PausedIdentityTags[0] != "id-aaa11111" {
		t.Fatalf("unexpected portal.target.test snapshot: %+v", byHost["portal.target.test"])
	}
}
