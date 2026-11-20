package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/llmrec"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"xbai/scope"
)

func TestCaptureLinkageAPITaskValidationAndAgentScope(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL DSN required")
	}
	s, finding, do := trafficEvidenceServer(t)
	previousCapture := s.m.TrafficEnabled()
	t.Cleanup(func() {
		if err := s.m.SetTrafficEnabled(previousCapture); err != nil {
			t.Error(err)
		}
	})
	h := s.Handler()
	for _, path := range []string{"/api/capture/bindings", "/api/capture/unassigned", "/api/capture/bindings/unknown"} {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if w.Code != 401 {
			t.Fatalf("anonymous route %s accepted: %d", path, w.Code)
		}
	}
	bad := do("POST", "/api/capture/bindings", fmt.Sprintf("{\"task_id\":%d,\"platform\":\"browser\"}", int64(9223372036854775807)))
	if bad.Code != 400 {
		t.Fatalf("nonexistent task accepted: %d", bad.Code)
	}
	stored, err := s.m.pg.GetFinding(finding.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	task := *stored.TaskID
	created := do("POST", "/api/capture/bindings", fmt.Sprintf("{\"task_id\":%d,\"platform\":\"browser\"}", task))
	if created.Code != 201 {
		t.Fatalf("binding create failed %d %s", created.Code, created.Body.String())
	}
	var b struct{ ID string }
	if err := json.Unmarshal(created.Body.Bytes(), &b); err != nil || b.ID == "" {
		t.Fatal("binding ID missing", err)
	}
	for _, tool := range s.captureLinkageTools() {
		if tool.Spec().Name != "capture_task_records" {
			continue
		}
		raw := fmt.Sprintf("{\"binding_id\":%q}", b.ID)
		for _, ctx := range []context.Context{context.Background(), llmrec.WithTaskID(context.Background(), fmt.Sprint(task+1))} {
			_, err := tool.Call(ctx, raw, scope.Scope{})
			if err == nil {
				t.Fatal("Agent accessed another task capture")
			}
		}
		body, err := tool.Call(llmrec.WithTaskID(context.Background(), fmt.Sprint(task)), raw, scope.Scope{})
		if err != nil || !strings.Contains(body, b.ID) {
			t.Fatal("current task capture unavailable", err)
		}
	}
	started := do("POST", "/api/capture/bindings/"+b.ID+"/actions", "{\"kind\":\"tap\"}")
	if started.Code != 201 {
		t.Fatal(started.Code, started.Body.String())
	}
	var action struct{ ID string }
	json.Unmarshal(started.Body.Bytes(), &action)
	mismatch := do("POST", "/api/capture/bindings/wrong/actions/"+action.ID+"/finish", "{}")
	if mismatch.Code != 404 {
		t.Fatal("action crossed binding")
	}
	stop := do("POST", "/api/capture/bindings/"+b.ID+"/stop", "{}")
	if stop.Code != 200 {
		t.Fatal("stop failed", stop.Code)
	}
}
