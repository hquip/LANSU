package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	authstate "lansu/identity"
	"lansu/intercept"
	"xbai/scope"
)

func waitForAuthentication(t *testing.T, s *Server, taskID int64, count int) []db.AuthRequest {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		rows, e := s.m.pg.ListAuthRequests(t.Context(), taskID, 0, false)
		if e != nil {
			t.Fatal(e)
		}
		if len(rows) == count {
			return rows
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("authentication wait did not become visible")
	return nil
}

func TestAuthenticationWaitReturnsToSameCallOnlyAfterVerifiedIdentity(t *testing.T) {
	s, taskID, create, _ := identityFixture(t)
	p := create("Owned A", "A")
	ctx, cancel := context.WithCancel(agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: taskID}))
	defer cancel()
	conversation, e := s.m.pg.CreateConversation("pentest", "Auth wait fixture", nil)
	if e != nil {
		t.Fatal(e)
	}
	ctx = intercept.WithConvID(ctx, conversation.ID)
	done := make(chan error, 1)
	var resumed atomic.Int32
	go func() {
		body, _ := json.Marshal(map[string]any{"profile_id": p.ID, "kind": "otp"})
		text, e := s.authWaitTool().Call(ctx, string(body), scope.Scope{})
		if e == nil {
			if !strings.Contains(text, p.ID) {
				e = errors.New("identity reference missing")
			}
			resumed.Add(1)
		}
		done <- e
	}()
	rows := waitForAuthentication(t, s, taskID, 1)
	select {
	case <-done:
		t.Fatal("execution continued before user authentication")
	default:
	}
	if resumed.Load() != 0 {
		t.Fatal("execution already resumed")
	}
	// Updating only the UI/request state is insufficient: the persisted profile
	// must have passed the identity probe and anonymous control at this version.
	if n, e := s.m.pg.CompleteAuthRequests(t.Context(), taskID, p.ID, p.Version); e != nil || n != 0 {
		t.Fatal("unverified profile resumed execution")
	}
	verified, e := s.identityStore().Verify(t.Context(), taskID, p.ID)
	if e != nil || verified.State != "verified" {
		t.Fatal("owned identity not verified")
	}
	if e = s.completeIdentityWaits(t.Context(), verified); e != nil {
		t.Fatal(e)
	}
	select {
	case e := <-done:
		if e != nil {
			t.Fatal(e)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("original call was not resumed")
	}
	r, e := s.m.pg.AuthRequest(t.Context(), rows[0].ID)
	if e != nil || r.State != "verified" || r.ResumedAt == nil || resumed.Load() != 1 {
		t.Fatal("authentication was not delivered exactly once")
	}
	if again, e := s.m.pg.ConsumeAuthRequest(t.Context(), r.ID, verified.Version); e != nil || again {
		t.Fatal("authentication result delivered twice")
	}
	public, _ := json.Marshal(r)
	if strings.Contains(string(public), "opaque-fixture") || strings.Contains(string(public), "sealed") {
		t.Fatal("authentication card leaked credentials")
	}
	activities, _, e := s.m.pg.ConvActivityList(conversation.ID, 0, 100)
	if e != nil {
		t.Fatal(e)
	}
	if len(activities) < 2 {
		t.Fatal("waiting and continuation notifications were not published to the originating chat")
	}
}

func TestAuthenticationConcurrentLoginSubmitsOnceAndResumesBothWaiters(t *testing.T) {
	s, record, _ := trafficEvidenceServer(t)
	f, _ := s.m.pg.GetFinding(record.FindingID)
	taskID := *f.TaskID
	var logins atomic.Int32
	site := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/login" {
			logins.Add(1)
			fmt.Fprint(w, `{"requires_mfa":true}`)
			return
		}
		cookie, _ := r.Cookie("sid")
		if cookie == nil || cookie.Value != "owned-auth-session" {
			w.WriteHeader(401)
			fmt.Fprint(w, `{"error":"unauthorized"}`)
			return
		}
		fmt.Fprint(w, `{"user":{"id":"A","role":"member"}}`)
	}))
	defer site.Close()
	s.identityHTTPClient = &http.Client{Transport: &http.Transport{Proxy: nil}}
	p, e := s.identityStore().Import(t.Context(), taskID, authstate.Import{Label: "Owned MFA", Origin: site.URL, Probe: authstate.Probe{URL: site.URL + "/me", SubjectPath: "user.id", ExpectedSubject: "A"}, Login: authstate.Login{URL: site.URL + "/login"}, Credentials: authstate.Credentials{Username: "fixture-user", Password: "fixture-password"}})
	if e != nil {
		t.Fatal(e)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	done := make(chan error, 2)
	for i := 0; i < 2; i++ {
		c, e := s.m.pg.CreateConversation("pentest", fmt.Sprintf("Auth worker %d", i), nil)
		if e != nil {
			t.Fatal(e)
		}
		callCtx := intercept.WithConvID(agent.WithRunInfo(ctx, agent.RunInfo{TaskID: taskID}), c.ID)
		go func() { _, e := s.loginIdentityWithHuman(callCtx, taskID, p.ID); done <- e }()
	}
	var rows []db.AuthRequest
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		rows, e = s.m.pg.ListAuthRequests(t.Context(), taskID, 0, false)
		if e != nil {
			t.Fatal(e)
		}
		if len(rows) == 2 {
			break
		}
		select {
		case failure := <-done:
			t.Fatalf("login caller returned before authentication: %v", failure)
		default:
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(rows) != 2 {
		t.Fatalf("expected two independent waiters, got %d", len(rows))
	}
	if logins.Load() != 1 {
		t.Fatalf("login was replayed %d times", logins.Load())
	}
	current, _, e := s.identityStore().Load(t.Context(), taskID, p.ID)
	if e != nil {
		t.Fatal(e)
	}
	current, e = s.identityStore().Replace(t.Context(), taskID, p.ID, current.Version, authstate.Credentials{Cookies: []authstate.Cookie{{Name: "sid", Value: "owned-auth-session", Path: "/"}}})
	if e != nil {
		t.Fatal(e)
	}
	current, e = s.identityStore().Verify(t.Context(), taskID, p.ID)
	if e != nil || current.State != "verified" {
		t.Fatal("MFA fixture did not verify")
	}
	if e = s.completeIdentityWaits(t.Context(), current); e != nil {
		t.Fatal(e)
	}
	for i := 0; i < 2; i++ {
		select {
		case e := <-done:
			if e != nil {
				t.Fatal(e)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("authentication waiter not resumed")
		}
	}
	for _, row := range rows {
		got, e := s.m.pg.AuthRequest(t.Context(), row.ID)
		if e != nil || got.ResumedAt == nil {
			t.Fatal("one worker lost its authentication result")
		}
	}
	if logins.Load() != 1 {
		t.Fatal("authentication completion replayed the login")
	}
}

func TestAuthenticationStopPauseAndExpiryNeverResumeOldExecution(t *testing.T) {
	for _, mode := range []string{"stop", "pause", "expiry"} {
		t.Run(mode, func(t *testing.T) {
			s, taskID, create, _ := identityFixture(t)
			p := create("A", "A")
			ctx, cancel := context.WithCancel(agent.WithRunInfo(t.Context(), agent.RunInfo{TaskID: taskID}))
			defer cancel()
			done := make(chan error, 1)
			go func() {
				body, _ := json.Marshal(map[string]any{"profile_id": p.ID, "kind": "mfa"})
				_, e := s.authWaitTool().Call(ctx, string(body), scope.Scope{})
				done <- e
			}()
			rows := waitForAuthentication(t, s, taskID, 1)
			switch mode {
			case "stop":
				cancel()
			case "pause":
				if e := s.m.SetTaskPaused(fmt.Sprint(taskID), true); e != nil {
					t.Fatal(e)
				}
			case "expiry":
				s.m.pg.Exec("UPDATE task_auth_requests SET expires_at=now()-interval '1 second' WHERE id=$1", rows[0].ID)
			}
			select {
			case e := <-done:
				if e == nil {
					t.Fatal("cancelled wait returned success")
				}
			case <-time.After(3 * time.Second):
				t.Fatal("wait did not stop")
			}
			verified, e := s.identityStore().Verify(t.Context(), taskID, p.ID)
			if e != nil {
				t.Fatal(e)
			}
			if e = s.completeIdentityWaits(t.Context(), verified); e != nil {
				t.Fatal(e)
			}
			got, e := s.m.pg.AuthRequest(t.Context(), rows[0].ID)
			if e != nil || got.ResumedAt != nil || got.State == "verified" {
				t.Fatal("late authentication restarted an old execution")
			}
		})
	}
}

func TestAuthenticationRestartOnlyPausesTasksWithUnconsumedWaits(t *testing.T) {
	s, taskID, create, _ := identityFixture(t)
	p := create("A", "A")
	r, _, e := s.m.pg.CreateAuthRequest(t.Context(), db.AuthRequest{TaskID: taskID, ProfileID: p.ID, OwnerKey: "restart-fixture", AgentKey: "pentest", Kind: "qr", ProfileVersion: p.Version})
	if e != nil {
		t.Fatal(e)
	}
	other, e := s.m.pg.CreateTask("Untouched existing task", "fixture", nil, 0, 0)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.m.pg.RecoverAuthRequests(); e != nil {
		t.Fatal(e)
	}
	got, e := s.m.pg.AuthRequest(t.Context(), r.ID)
	if e != nil || got.State != "interrupted" || !got.TaskPaused {
		t.Fatal("restart replayed or lost the human wait")
	}
	unchanged, e := s.m.pg.GetTask(other.ID)
	if e != nil || unchanged.Paused {
		t.Fatal("authentication recovery paused an unrelated task")
	}
}

func TestAuthenticationControllerReceivesReferencesAndRequestOwnership(t *testing.T) {
	s, c, ctx := managedTaskFixture(t)
	if _, e := s.m.pg.Exec("UPDATE conversations SET task_mode='single' WHERE id=$1", c.ID); e != nil {
		t.Fatal(e)
	}
	row, e := s.startAgentTask(ctx, startAgentTaskArgs{RequestKey: "auth-reference", Description: "Owned auth task", Goal: "Wait for an owned identity", Scope: "Local fixture", ExecutionAgent: "pentest", Acceptance: []string{"Verified identity reference"}})
	if e != nil {
		t.Fatal(e)
	}
	p, e := s.identityStore().Import(t.Context(), row.TaskID, authstate.Import{Label: "Owned reference", Origin: "http://owned.invalid", Probe: authstate.Probe{URL: "http://owned.invalid/me", SubjectPath: "user.id", ExpectedSubject: "A"}, Credentials: authstate.Credentials{Username: "private-name", Password: "private-password", Headers: map[string]string{"Authorization": "Bearer private-token"}}})
	if e != nil {
		t.Fatal(e)
	}
	r, _, e := s.m.pg.CreateAuthRequest(t.Context(), db.AuthRequest{TaskID: row.TaskID, ProfileID: p.ID, OwnerKey: "reference-fixture", AgentKey: "pentest", Kind: "otp", ProfileVersion: p.Version, ControllerConversationID: &c.ID})
	if e != nil {
		t.Fatal(e)
	}
	defer s.m.pg.EndAuthRequest(context.Background(), r.ID, "cancelled", "test_complete")
	result, e := s.agentTaskResult(row, false)
	if e != nil || result.IsError {
		t.Fatal("controller metadata unavailable")
	}
	text := result.Flatten()
	if !strings.Contains(text, p.ID) || !strings.Contains(text, "auth_requests") || !strings.Contains(text, "auth_profiles") {
		t.Fatal("controller lost task-owned authentication routing")
	}
	for _, secret := range []string{"private-password", "private-token", "private-name"} {
		if strings.Contains(text, secret) {
			t.Fatal("controller received raw credentials")
		}
	}
	requests, e := s.m.pg.ListAuthRequests(t.Context(), 0, c.ID, false)
	if e != nil || len(requests) != 1 || requests[0].ID != r.ID {
		t.Fatal("authentication card not routed to Auto")
	}
}
