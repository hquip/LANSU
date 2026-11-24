package server

import (
	"fmt"
	"net/http"
	"strings"
	"testing"

	"lansu/db"
)

func TestLootHTTPSettingsScopeAndStatus(t *testing.T) {
	s, initial, request := trafficEvidenceServer(t)
	f, err := s.m.pg.GetFinding(initial.FindingID)
	if err != nil {
		t.Fatal(err)
	}
	taskID := *f.TaskID
	if r := request("PUT", "/api/settings", `{"task_intelligence_enabled":true}`); r.Code != http.StatusOK {
		t.Fatal(r.Code, r.Body)
	}
	defer s.m.pg.SetBool(db.SettingTaskIntelligence, false)
	in := db.LootInput{LootType: "jwt_secret", Label: "local jwt", Secret: map[string]string{"secret": "fixture-jwt"}, Evidence: "local fixture evidence", Confidence: "observed"}
	item, err := s.m.pg.RecordLoot(t.Context(), taskID, 0, "qa", in)
	if err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("/api/tasks/%d/loot", taskID)
	r := request("GET", base, "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), "fixture-jwt") {
		t.Fatalf("list failed: %d %s", r.Code, r.Body)
	}
	r = request("GET", fmt.Sprintf("%s/%d", base, item.ID), "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), "fixture-jwt") {
		t.Fatalf("detail failed: %d %s", r.Code, r.Body)
	}
	r = request("PATCH", fmt.Sprintf("%s/%d", base, item.ID), `{"status":"verified"}`)
	if r.Code != 200 {
		t.Fatal(r.Code, r.Body)
	}
	r = request("PATCH", fmt.Sprintf("%s/%d", base, item.ID), `{"status":"bad"}`)
	if r.Code != 400 {
		t.Fatal("invalid status accepted", r.Code, r.Body)
	}
	other, err := s.m.pg.CreateTask("unrelated loot API", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer s.m.pg.DeleteTask(other.ID)
	r = request("GET", fmt.Sprintf("/api/tasks/%d/loot/%d", other.ID, item.ID), "")
	if r.Code != 404 {
		t.Fatal("cross task access", r.Code, r.Body)
	}
	if _, err = s.m.pg.Exec(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, other.ID, taskID); err != nil {
		t.Fatal(err)
	}
	r = request("GET", fmt.Sprintf("/api/tasks/%d/loot/%d", other.ID, item.ID), "")
	if r.Code != 200 || !strings.Contains(r.Body.String(), `"inherited":true`) {
		t.Fatal("inherited read failed", r.Code, r.Body)
	}
	r = request("PATCH", fmt.Sprintf("/api/tasks/%d/loot/%d", other.ID, item.ID), `{"status":"invalid"}`)
	if r.Code != 404 {
		t.Fatal("inherited mutation accepted", r.Code, r.Body)
	}
}
