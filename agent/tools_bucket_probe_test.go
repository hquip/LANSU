package agent

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"lansu/db"
	"lansu/recon/bucketprobe"
	actool "xbai/tool"
)

func TestAnalyzeStorageBucketRecordsObservation(t *testing.T) {
	const base = "https://demo.s3.amazonaws.com/"
	const listing = `<ListBucketResult><Name>demo</Name><IsTruncated>false</IsTruncated></ListBucketResult>`
	d := testDB(t)
	defer d.Close()
	for _, tt := range []struct {
		name           string
		status         int
		requestHeaders map[string]string
		want           bucketprobe.Classification
		finding        bool
	}{
		{"public", 200, map[string]string{}, bucketprobe.PublicList, true},
		{"denied", 403, map[string]string{}, bucketprobe.Denied, false},
		{"unproven", 200, nil, bucketprobe.Inconclusive, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			task, err := d.CreateTask("Bucket evidence", "offline fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer d.DeleteTask(task.ID)
			store := d.Exploration(task.ExplorationID)
			before, err := store.ListByKind(db.KindFact, 10)
			if err != nil {
				t.Fatal(err)
			}
			ts := NewToolSet(store, "auth_logic_tester")
			ts.SetTaskID(task.ID)
			raw, _ := json.Marshal(map[string]any{"url": base, "results": []bucketprobe.ProbeResult{{
				Method: "GET", URL: base, Status: tt.status, Body: listing, RequestHeaders: tt.requestHeaders,
			}}})
			res, err := actool.CallResult(t.Context(), ts.analyzeStorageBucket(), raw, nil)
			if err != nil || res.IsError {
				t.Fatalf("analyzer returned %v: %s", err, res.Flatten())
			}
			var output struct {
				bucketprobe.Report
				FactID          int64 `json:"fact_id"`
				FindingRecorded bool  `json:"finding_recorded"`
			}
			if err := json.Unmarshal([]byte(res.Flatten()), &output); err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(output.Classifications, []bucketprobe.Classification{tt.want}) || output.FindingRecorded != tt.finding {
				t.Fatalf("unexpected classification/finding: %+v", output)
			}
			facts, err := store.ListByKind(db.KindFact, 10)
			if err != nil || len(facts) != len(before)+1 || facts[0].ID != output.FactID {
				t.Fatalf("observation not persisted: %v, %v", facts, err)
			}
			var fact factItem
			if err := json.Unmarshal(facts[0].Payload, &fact); err != nil || fact.Confidence != "observed" || !strings.Contains(fact.Summary, string(tt.want)) {
				t.Fatalf("incorrect observation payload: %v, %v", fact, err)
			}
			findings, err := store.ListByKind(db.KindFinding, 10)
			wantFindings := 0
			if tt.finding {
				wantFindings = 1
			}
			if err != nil || len(findings) != wantFindings {
				t.Fatalf("unexpected persisted findings: %v, %v", findings, err)
			}
		})
	}
}

func TestAnalyzeStorageBucketRequiresExistingResponses(t *testing.T) {
	for _, input := range []string{
		`{"url":"https://demo.s3.amazonaws.com/"}`,
		`{"url":"https://demo.s3.amazonaws.com/","results":[]}`,
	} {
		ts := NewToolSet(nil, "")
		res, err := actool.CallResult(t.Context(), ts.analyzeStorageBucket(), json.RawMessage(input), nil)
		if err != nil || !res.IsError || !strings.Contains(res.Flatten(), "提供已获得的 HTTP 响应") {
			t.Fatalf("expected existing-response error, got %v: %s", err, res.Flatten())
		}
	}
}

func TestAnalyzeStorageBucketWithoutExploration(t *testing.T) {
	for _, tool := range NewToolSet(nil, "").AllDomainTools() {
		if tool.Spec().Name != "analyze_storage_bucket" {
			continue
		}
		const input = `{"url":"https://demo.s3.amazonaws.com","results":[{"method":"GET","url":"https://demo.s3.amazonaws.com","status":403,"request_headers":{}}]}`
		res, err := actool.CallResult(t.Context(), tool, json.RawMessage(input), nil)
		if err != nil || res.IsError || !strings.Contains(res.Flatten(), `"classifications":["denied"]`) || strings.Contains(res.Flatten(), "fact_id") {
			t.Fatalf("expected a report without writeback, got %v: %s", err, res.Flatten())
		}
		return
	}
	t.Fatal("analyzer absent from the domain registry")
}
