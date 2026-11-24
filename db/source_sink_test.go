package db

import (
	"errors"
	"fmt"
	"testing"
)

func testSourceSinkInput() SourceSinkInput {
	return SourceSinkInput{
		SinkType:   "sql_injection",
		RoutePath:  "/api/v1/orders/{id}",
		HTTPMethod: "get",
		ParamSpec:  []SourceSinkParam{{Name: "id", In: "path", Shape: "int"}},
		AuthGap:    "missing",
		SourceRef:  "src/api/order.go:L128",
		Basis:      "id 直接拼接进 SQL，路由未经过 authMiddleware",
		Confidence: "inferred",
	}
}

func TestNormalizeSourceSinkValidation(t *testing.T) {
	cases := []SourceSinkInput{
		{SinkType: "nope", RoutePath: "/a", SourceRef: "f:1", Basis: "b", Confidence: "inferred"},
		{SinkType: "ssrf", RoutePath: "", SourceRef: "f:1", Basis: "b", Confidence: "inferred"},
		{SinkType: "ssrf", RoutePath: "/a", SourceRef: "", Basis: "b", Confidence: "inferred"},
		{SinkType: "ssrf", RoutePath: "/a", SourceRef: "f:1", Basis: "", Confidence: "inferred"},
		{SinkType: "ssrf", RoutePath: "/a", SourceRef: "f:1", Basis: "b", Confidence: ""},
		{SinkType: "ssrf", RoutePath: "/a", SourceRef: "f:1", Basis: "b", Confidence: "bogus"},
		{SinkType: "ssrf", RoutePath: "/a", HTTPMethod: "FETCH", SourceRef: "f:1", Basis: "b", Confidence: "inferred"},
		{SinkType: "ssrf", RoutePath: "/a", SourceRef: "f:1", Basis: "b", Confidence: "inferred", AuthGap: "weird"},
		{SinkType: "ssrf", RoutePath: "/a", SourceRef: "f:1", Basis: "b", Confidence: "inferred", Status: "confirmed"},
		{SinkType: "ssrf", RoutePath: "/a", SourceRef: "f:1", Basis: "b", Confidence: "observed", ParamSpec: []SourceSinkParam{{Name: "x", In: "nowhere"}}},
		{SinkType: "ssrf", RoutePath: "/a", SourceRef: "f:1", Basis: "b", Confidence: "observed", ParamSpec: []SourceSinkParam{{Name: "", In: "query"}}},
	}
	for i, in := range cases {
		if _, err := NormalizeSourceSink(in); !errors.Is(err, ErrSourceSinkInvalid) {
			t.Fatalf("case %d accepted invalid source sink: %+v (%v)", i, in, err)
		}
	}
	got, err := NormalizeSourceSink(testSourceSinkInput())
	if err != nil {
		t.Fatalf("valid input rejected: %v", err)
	}
	if got.Status != "unverified" || got.AuthGap != "missing" || got.HTTPMethod != "GET" || len(got.ParamSpec) != 1 || got.ParamSpec[0].In != "path" {
		t.Fatalf("normalization unexpected: %+v", got)
	}
}

func TestSourceSinkRecordDedupOwnershipAndList(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	first, err := d.CreateTask("sink source", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(first.ID)
	second, err := d.CreateTask("sink unrelated", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(second.ID)
	node, err := d.Exploration(first.ExplorationID).AddIntent(map[string]any{"summary": "sink fixture"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}

	in := testSourceSinkInput()
	item, err := d.RecordSourceSink(t.Context(), first.ID, node, "worker-qa", in)
	if err != nil {
		t.Fatal(err)
	}
	again, err := d.RecordSourceSink(t.Context(), first.ID, node, "worker-qa", in)
	if err != nil || again.ID != item.ID {
		t.Fatalf("dedup failed: %+v %v", again, err)
	}

	// update: unverified row accepts refreshed metadata.
	upd := in
	upd.HTTPMethod = "POST"
	upd.AuthGap = "partial"
	refreshed, err := d.RecordSourceSink(t.Context(), first.ID, node, "worker-qa", upd)
	if err != nil || refreshed.ID != item.ID || refreshed.HTTPMethod != "POST" || refreshed.AuthGap != "partial" {
		t.Fatalf("update-in-place failed: %+v %v", refreshed, err)
	}

	// cross-task source node is rejected.
	if _, err = d.RecordSourceSink(t.Context(), second.ID, node, "qa", in); !errors.Is(err, ErrSourceSinkInvalid) {
		t.Fatalf("cross-task node accepted: %v", err)
	}

	// scope gate: authorized vs foreign target asset.
	var firstAsset, secondAsset int64
	if err = d.QueryRow(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("sink-first-%d.example", first.ID), first.ID).Scan(&firstAsset); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("sink-second-%d.example", second.ID), second.ID).Scan(&secondAsset); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=ANY($1::bigint[])`, []int64{firstAsset, secondAsset})
	authorized := testSourceSinkInput()
	authorized.RoutePath = "/api/v1/with-asset"
	authorized.TargetAssetID = &firstAsset
	if _, err = d.RecordSourceSink(t.Context(), first.ID, 0, "qa", authorized); err != nil {
		t.Fatalf("authorized asset rejected: %v", err)
	}
	authorized.TargetAssetID = &secondAsset
	if _, err = d.RecordSourceSink(t.Context(), first.ID, 0, "qa", authorized); !errors.Is(err, ErrSourceSinkInvalid) {
		t.Fatalf("foreign asset accepted: %v", err)
	}

	// finding scope gate.
	var firstFinding, secondFinding int64
	if err = d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name) VALUES($1,'sink-test','first') RETURNING id`, first.ID).Scan(&firstFinding); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name) VALUES($1,'sink-test','second') RETURNING id`, second.ID).Scan(&secondFinding); err != nil {
		t.Fatal(err)
	}
	fin := testSourceSinkInput()
	fin.RoutePath = "/api/v1/with-finding"
	fin.FindingID = &firstFinding
	if _, err = d.RecordSourceSink(t.Context(), first.ID, 0, "qa", fin); err != nil {
		t.Fatalf("authorized finding rejected: %v", err)
	}
	fin.FindingID = &secondFinding
	if _, err = d.RecordSourceSink(t.Context(), first.ID, 0, "qa", fin); !errors.Is(err, ErrSourceSinkInvalid) {
		t.Fatalf("foreign finding accepted: %v", err)
	}

	// list scoping: unrelated task sees nothing; related task inherits.
	page, err := d.ListSourceSinks(t.Context(), SourceSinkFilter{TaskID: first.ID})
	if err != nil || page.Total != 3 || page.Counts["sql_injection"] != 3 {
		t.Fatalf("list failed: %+v %v", page, err)
	}
	empty, err := d.ListSourceSinks(t.Context(), SourceSinkFilter{TaskID: second.ID})
	if err != nil || empty.Total != 0 {
		t.Fatalf("unrelated task sees sinks: %+v %v", empty, err)
	}
	if _, err = d.Exec(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, second.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	inherited, err := d.ListSourceSinks(t.Context(), SourceSinkFilter{TaskID: second.ID})
	if err != nil || inherited.Total != 3 || !inherited.Items[0].Inherited {
		t.Fatalf("inheritance failed: %+v %v", inherited, err)
	}

	// status update is task-scoped.
	if err = d.UpdateSourceSinkStatus(t.Context(), second.ID, item.ID, "confirmed"); !errors.Is(err, ErrSourceSinkNotFound) {
		t.Fatalf("cross-task mutation accepted: %v", err)
	}
	if err = d.UpdateSourceSinkStatus(t.Context(), first.ID, item.ID, "confirmed"); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetSourceSink(t.Context(), item.ID)
	if err != nil || got.Status != "confirmed" {
		t.Fatalf("status update failed: %+v %v", got, err)
	}

	// once non-unverified, dedup keeps the triaged status and metadata.
	locked := upd
	locked.AuthGap = "none"
	if _, err = d.RecordSourceSink(t.Context(), first.ID, node, "qa", locked); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetSourceSink(t.Context(), item.ID)
	if err != nil || got.Status != "confirmed" || got.AuthGap != "partial" {
		t.Fatalf("confirmed row overwritten by re-record: %+v %v", got, err)
	}
}
