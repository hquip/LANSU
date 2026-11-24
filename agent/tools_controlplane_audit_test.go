package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
	"lansu/recon/controlplane"
	actool "xbai/tool"
)

func TestAnalyzeControlPlaneExposureRecordsEvidence(t *testing.T) {
	const base = "https://control.example"
	const privateValue = "fixture-sensitive-key-value"
	const trafficID = "1700000000-0001"
	const list = `{"action":"get","node":{"key":"/fixture","value":"` + privateValue + `"}}`
	anon := map[string]string{}
	d := testDB(t)
	defer d.Close()
	for _, tc := range []struct {
		name, path, body string
		status           int
		requestHeaders   map[string]string
		outcome          controlplane.Outcome
		findings         int
	}{
		{"sensitive", "/v2/keys", list, 200, anon, controlplane.UnauthExposed, 1},
		{"health only", "/version", `{"etcdserver":"3.5.0","etcdcluster":"3.5.0"}`, 200, anon, controlplane.UnauthExposed, 0},
		{"empty docker list", "/v1.45/containers/json", `[]`, 200, anon, controlplane.UnauthExposed, 0},
		{"denied", "/v2/keys", "", 403, anon, controlplane.AuthRequired, 0},
		{"unproven", "/v2/keys", list, 200, nil, controlplane.Inconclusive, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			task, err := d.CreateTask("Control-plane evidence", "Offline fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteTask(task.ID)
			store := d.Exploration(task.ExplorationID)
			baseline, err := store.ListByKind(db.KindFact, 10)
			if err != nil {
				t.Fatal(err)
			}
			ts := NewToolSet(store, "auth_logic_tester")
			ts.SetTaskID(task.ID)
			raw, _ := json.Marshal(map[string]any{"url": base, "results": []map[string]any{{
				"method": "GET", "url": base + tc.path, "status": tc.status, "body": tc.body,
				"request_headers": tc.requestHeaders, "traffic_id": trafficID,
				"headers": map[string]string{"API-Version": "1.45"},
			}}})
			res, err := actool.CallResult(t.Context(), ts.analyzeControlPlaneExposure(), raw, nil)
			if err != nil || res.IsError {
				t.Fatalf("analyzer: %v: %s", err, res.Flatten())
			}
			var got struct {
				controlplane.Report
				FactID          int64 `json:"fact_id"`
				FindingRecorded bool  `json:"finding_recorded"`
				FindingID       int64 `json:"finding_id,string"`
				FindingNodeID   int64 `json:"finding_node_id,string"`
			}
			if err := json.Unmarshal([]byte(res.Flatten()), &got); err != nil {
				t.Fatal(err)
			}
			if len(got.Outcomes) != 1 || got.Outcomes[0] != tc.outcome || got.FindingRecorded != (tc.findings > 0) {
				t.Fatalf("incorrect classification or finding status: %+v", got)
			}
			facts, err := store.ListByKind(db.KindFact, 10)
			if err != nil || len(facts) != len(baseline)+1 || facts[0].ID != got.FactID {
				t.Fatalf("observation not persisted: %v, %v", facts, err)
			}
			var observed factItem
			if err := json.Unmarshal(facts[0].Payload, &observed); err != nil || observed.Confidence != "observed" ||
				!strings.Contains(observed.Summary, string(tc.outcome)) || strings.Contains(observed.Evidence, privateValue) {
				t.Fatalf("incorrect or unredacted observation: %v", err)
			}
			findings, err := store.ListByKind(db.KindFinding, 10)
			if err != nil || len(findings) != tc.findings {
				t.Fatalf("expected %d findings, got %v, %v", tc.findings, findings, err)
			}
			if len(findings) != 0 {
				f, err := d.GetFinding(got.FindingID)
				if err != nil || f == nil || findings[0].ID != got.FindingNodeID ||
					!strings.Contains(f.Evidence, trafficID) || strings.Contains(f.Evidence, privateValue) {
					t.Fatalf("finding lost identifiers or redacted provenance: %v", err)
				}
			}
		})
	}
}

func TestAnalyzeControlPlaneExposureRequiresExistingResponses(t *testing.T) {
	for _, raw := range []string{
		`{"url":"https://control.example"}`,
		`{"url":"https://control.example","results":[]}`,
	} {
		ts := NewToolSet(nil, "")
		res, err := actool.CallResult(t.Context(), ts.analyzeControlPlaneExposure(), json.RawMessage(raw), nil)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "提供已获得的 HTTP 响应") {
			t.Fatalf("expected existing-response error, got %v: %s", err, res.Flatten())
		}
	}
}

func TestAnalyzeControlPlaneExposureWithoutExploration(t *testing.T) {
	for _, tool := range NewToolSet(nil, "").AllDomainTools() {
		if tool.Spec().Name != "analyze_controlplane_exposure" {
			continue
		}
		const input = `{"url":"https://control.example","results":[{"method":"GET","url":"https://control.example/api","status":403,"request_headers":{}}]}`
		res, err := actool.CallResult(t.Context(), tool, json.RawMessage(input), nil)
		if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"outcomes":["auth_required"]`) || strings.Contains(res.Flatten(), "fact_id") {
			t.Fatalf("expected a report without writeback, got %v: %s", err, res.Flatten())
		}
		return
	}
	t.Fatal("analyzer absent from the domain registry")
}
