package c2lab

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLoopbackSimulationRegistrationHeartbeatAndReceipts(t *testing.T) {
	fixture := NewSimulator()
	if e := fixture.Register("demo-webshell", "模拟会话"); e != nil {
		t.Fatal(e)
	}
	fixture.mu.Lock()
	session := fixture.sessions["demo-webshell"]
	session.LastSeen = time.Now().Add(-3 * time.Minute)
	fixture.sessions[session.ID] = session
	fixture.mu.Unlock()
	server := httptest.NewServer(fixture)
	defer server.Close()
	client, e := NewClient(server.URL, "owner-1")
	if e != nil {
		t.Fatal(e)
	}
	ctx := context.Background()
	sessions, e := client.Sessions(ctx)
	if e != nil || len(sessions.Sessions) != 1 || sessions.Sessions[0].Online {
		t.Fatal("stale heartbeat treated online", e)
	}
	if !fixture.Heartbeat(session.ID) {
		t.Fatal("heartbeat rejected")
	}
	sessions, e = client.Sessions(ctx)
	if e != nil || !sessions.Sessions[0].Online || sessions.Sessions[0].Kind != "webshell_fixture" {
		t.Fatal("fixture registration/heartbeat not visible", e)
	}
	first, e := client.Observe(ctx, session.ID, "stable-key")
	if e != nil || first.Observation.State != "completed" {
		t.Fatal(e)
	}
	again, e := client.Observe(ctx, session.ID, "stable-key")
	if e != nil || again.Observation.ID != first.Observation.ID {
		t.Fatal("retry duplicated a fixture task", e)
	}
	if _, e = client.Observation(ctx, first.Observation.ID); e != nil {
		t.Fatal(e)
	}
	foreign, _ := NewClient(server.URL, "owner-2")
	if _, e = foreign.Observation(ctx, first.Observation.ID); e == nil {
		t.Fatal("receipt crossed owner boundary")
	}
	request, _ := http.NewRequest(http.MethodPost, server.URL+"/v1/observations", strings.NewReader(`{"session_id":"demo-webshell","operation":"inventory_fixture","command":"unsupported"}`))
	request.Header.Set("X-Lansu-Lab-Owner", "owner-1")
	request.Header.Set("Idempotency-Key", "extra")
	response, e := http.DefaultClient.Do(request)
	if e != nil {
		t.Fatal(e)
	}
	response.Body.Close()
	if response.StatusCode != 400 {
		t.Fatal("arbitrary command field accepted")
	}
}
func TestSimulationClientRejectsRemoteURLsRedirectsAndRealProtocol(t *testing.T) {
	for _, endpoint := range []string{"http://10.0.0.1:80", "http://example.com", "http://localhost:80", "http://127.0.0.1/a", "http://user:pass@127.0.0.1", "http://127.0.0.1?x=1", "file:///etc/passwd"} {
		if _, e := Endpoint(endpoint); e == nil {
			t.Fatalf("accepted invalid fixture address: %s", endpoint)
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://example.com", http.StatusFound)
	}))
	defer server.Close()
	client, _ := NewClient(server.URL, "test")
	if _, e := client.Health(context.Background()); e == nil {
		t.Fatal("redirect accepted")
	}
	wrong := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"protocol":"other","simulated":false,"ready":true}`))
	}))
	defer wrong.Close()
	client, _ = NewClient(wrong.URL, "test")
	if _, e := client.Health(context.Background()); e == nil {
		t.Fatal("non-simulation service accepted")
	}
}
