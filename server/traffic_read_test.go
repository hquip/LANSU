package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"lansu/traffic"
)

func TestTrafficReadSchemaUpgradePreservesCustomConfiguration(t *testing.T) {
	s, _, _ := trafficEvidenceServer(t)
	pg := s.m.pg
	previous, err := pg.GetTool("traffic_get")
	if err != nil || previous == nil {
		t.Fatal("traffic tool not seeded", err)
	}
	t.Cleanup(func() {
		bindings, _ := json.Marshal(previous.Agents)
		_ = pg.UpdateTool(previous.Key, previous.Description, previous.Schema, bindings, previous.Enabled)
	})
	custom := json.RawMessage(`{"type":"object","properties":{"id":{"type":"string","description":"my custom id hint"}},"required":["id"]}`)
	if err := pg.UpdateTool("traffic_get", "custom read guidance", custom, json.RawMessage(`["worker"]`), false); err != nil {
		t.Fatal(err)
	}
	for _, tool := range traffic.SeedToolMetas() {
		if tool.Spec().Name == "traffic_get" {
			upgradeTrafficReadTool(pg, tool)
			upgradeTrafficReadTool(pg, tool)
		}
	}
	current, err := pg.GetTool("traffic_get")
	if err != nil || current == nil {
		t.Fatal(err)
	}
	if current.Enabled || !reflect.DeepEqual(current.Agents, []string{"worker"}) || !strings.HasPrefix(current.Description, "custom read guidance") {
		t.Fatal("schema upgrade overwrote the administrator's configuration")
	}
	var schema struct {
		Properties map[string]map[string]any `json:"properties"`
	}
	if err := json.Unmarshal(current.Schema, &schema); err != nil {
		t.Fatal(err)
	}
	if schema.Properties["id"]["description"] != "my custom id hint" {
		t.Fatal("existing parameter override was lost")
	}
	for _, key := range []string{"part", "offset", "length"} {
		if schema.Properties[key] == nil {
			t.Errorf("new parameter %s is missing", key)
		}
	}
	if strings.Count(current.Description, "next_offset") != 1 {
		t.Fatal("restarting repeatedly duplicated the new guidance")
	}
}

func TestTrafficReadAPIProvidesCompleteRangesAndLegacyResponse(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "")
	if err != nil {
		t.Fatal(err)
	}
	defer tr.Close()
	s := &Server{m: &Manager{traffic: tr}}
	body := strings.Repeat("const 中文='完整😀';\n", 1000) + "FINAL_MARKER"
	seedServerEvidenceFlow(t, s, "range-test", []byte(body))
	var joined strings.Builder
	var offset int64
	for {
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/api/traffic/exchange?id=range-test&part=response&offset="+strconv.FormatInt(offset, 10)+"&length=8192", nil)
		s.getTrafficExchange(w, r)
		if w.Code != http.StatusOK {
			t.Fatal(w.Code, w.Body.String())
		}
		var page traffic.ReadPage
		if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil {
			t.Fatal(err)
		}
		joined.WriteString(page.Content)
		if page.Complete {
			break
		}
		if page.NextOffset <= offset {
			t.Fatal("API pagination made no progress")
		}
		offset = page.NextOffset
	}
	w := httptest.NewRecorder()
	s.getTrafficExchange(w, httptest.NewRequest("GET", "/api/traffic/exchange?id=range-test", nil))
	var legacy map[string]string
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &legacy) != nil || legacy["resp"] != joined.String() || !strings.HasSuffix(legacy["resp"], body) {
		t.Fatal("default API response changed or paged content differs")
	}
	for _, query := range []string{"part=wrong", "offset=-1", "length=0", "length=8193", "offset=bad"} {
		w := httptest.NewRecorder()
		s.getTrafficExchange(w, httptest.NewRequest("GET", "/api/traffic/exchange?id=range-test&"+query, nil))
		if w.Code != http.StatusBadRequest {
			t.Fatalf("invalid range %q returned %d", query, w.Code)
		}
	}
}
