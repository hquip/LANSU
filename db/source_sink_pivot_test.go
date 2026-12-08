package db

import (
	"errors"
	"fmt"
	"testing"
)

func TestDeriveSourceSinkProbeCandidatesScopeEnforced(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	task, err := d.CreateTask("sink probe", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	other, err := d.CreateTask("sink probe other", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)

	var webID, appID, crossID int64
	if err = d.QueryRow(`INSERT INTO assets(type,service_type,url,task_ids) VALUES('service','http',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("http://web-%d.example/", task.ID), task.ID).Scan(&webID); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`INSERT INTO assets(type,app_name,task_ids) VALUES('app',$1,ARRAY[$2]::bigint[]) RETURNING id`, "Authorized App", task.ID).Scan(&appID); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`INSERT INTO assets(type,service_type,url,task_ids) VALUES('service','http',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("http://cross-%d.example/", other.ID), other.ID).Scan(&crossID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, []int64{webID, appID, crossID})

	// Sink A: no explicit target -> pairs with every authorized web asset.
	sinkA, err := d.RecordSourceSink(t.Context(), task.ID, 0, "qa", SourceSinkInput{
		SinkType: "sql_injection", RoutePath: "/api/orders", SourceRef: "src/order.go:10", Basis: "tainted id -> query", Confidence: "observed", AuthGap: "missing",
	})
	if err != nil {
		t.Fatal(err)
	}
	// Sink B: explicit authorized target -> only that asset.
	sinkB, err := d.RecordSourceSink(t.Context(), task.ID, 0, "qa", SourceSinkInput{
		SinkType: "idor", RoutePath: "/api/users/{id}", SourceRef: "src/user.go:20", Basis: "no owner check", Confidence: "inferred", AuthGap: "partial", TargetAssetID: &webID,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Sink C: triaged (refuted) -> excluded from candidates.
	sinkC, err := d.RecordSourceSink(t.Context(), task.ID, 0, "qa", SourceSinkInput{
		SinkType: "ssrf", RoutePath: "/api/fetch", SourceRef: "src/fetch.go:30", Basis: "url param", Confidence: "inferred", AuthGap: "unknown",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = d.UpdateSourceSinkStatus(t.Context(), task.ID, sinkC.ID, "refuted"); err != nil {
		t.Fatal(err)
	}

	cands, err := d.DeriveSourceSinkProbeCandidates(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	bySink := map[int64]map[int64]bool{}
	for _, c := range cands {
		if c.TargetAssetID == crossID {
			t.Fatalf("cross-task asset %d appeared as probe candidate", crossID)
		}
		if c.SourceSinkID == sinkC.ID {
			t.Fatalf("triaged (refuted) sink %d should not produce candidates", sinkC.ID)
		}
		if bySink[c.SourceSinkID] == nil {
			bySink[c.SourceSinkID] = map[int64]bool{}
		}
		bySink[c.SourceSinkID][c.TargetAssetID] = true
	}
	if a := bySink[sinkA.ID]; !a[webID] || !a[appID] || len(a) != 2 {
		t.Fatalf("sinkA candidates = %v, want {%d,%d}", a, webID, appID)
	}
	if b := bySink[sinkB.ID]; !b[webID] || len(b) != 1 {
		t.Fatalf("sinkB candidates = %v, want {%d}", b, webID)
	}

	// No cross-task leakage: the other task sees none of this task's assets.
	if _, err = d.RecordSourceSink(t.Context(), other.ID, 0, "qa", SourceSinkInput{
		SinkType: "sql_injection", RoutePath: "/x", SourceRef: "s:1", Basis: "b", Confidence: "observed", AuthGap: "missing",
	}); err != nil {
		t.Fatal(err)
	}
	otherCands, err := d.DeriveSourceSinkProbeCandidates(t.Context(), other.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range otherCands {
		if c.TargetAssetID == webID || c.TargetAssetID == appID {
			t.Fatalf("task asset leaked into other task's candidates: %d", c.TargetAssetID)
		}
	}
}

func TestSourceSinkProbeDedupAndProvenance(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("sink probe dedup", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	var assetID int64
	if err = d.QueryRow(`INSERT INTO assets(type,service_type,url,task_ids) VALUES('service','http',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("http://svc-%d.example/", task.ID), task.ID).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)

	sink, err := d.RecordSourceSink(t.Context(), task.ID, 0, "qa", SourceSinkInput{
		SinkType: "command_exec", RoutePath: "/api/run", SourceRef: "src/run.go:5", Basis: "exec(user)", Confidence: "observed", AuthGap: "missing",
	})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "probe fixture"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	created, err := d.RecordSourceSinkProbe(t.Context(), task.ID, sink.ID, assetID, intentID, sink.SinkType, "qa")
	if err != nil || !created {
		t.Fatalf("first RecordSourceSinkProbe created=%v err=%v", created, err)
	}
	again, err := d.RecordSourceSinkProbe(t.Context(), task.ID, sink.ID, assetID, intentID, sink.SinkType, "qa")
	if err != nil || again {
		t.Fatalf("dedup failed: created=%v err=%v", again, err)
	}
	pairs, err := d.ExistingSourceSinkProbes(t.Context(), task.ID)
	if err != nil || !pairs[fmt.Sprintf("%d:%d", sink.ID, assetID)] {
		t.Fatalf("ExistingSourceSinkProbes missing pair: %+v %v", pairs, err)
	}
}

func TestAssembleSourceSinkChains(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("sink chain", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	var assetID int64
	if err = d.QueryRow(`INSERT INTO assets(type,service_type,url,task_ids) VALUES('service','http',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("http://svc-%d.example/", task.ID), task.ID).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)

	sink, err := d.RecordSourceSink(t.Context(), task.ID, 0, "qa", SourceSinkInput{SinkType: "sql_injection", RoutePath: "/api/x", SourceRef: "s:1", Basis: "b", Confidence: "observed", AuthGap: "missing"})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "probe"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	created, err := d.RecordSourceSinkProbe(t.Context(), task.ID, sink.ID, assetID, intentID, sink.SinkType, "qa")
	if err != nil || !created {
		t.Fatalf("RecordSourceSinkProbe created=%v err=%v", created, err)
	}
	findingID, err := d.AddFinding(task.ID, intentID, "sqli", "SQLi confirmed", "high", "sum", "ev", "qa", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.SetFindingStatus(findingID, FindingConfirmed); err != nil {
		t.Fatal(err)
	}
	chains, err := d.AssembleSourceSinkChains(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d", len(chains))
	}
	ch := chains[0]
	if ch.SourceSinkID != sink.ID || len(ch.Probes) != 1 {
		t.Fatalf("unexpected chain: %+v", ch)
	}
	pv := ch.Probes[0]
	if pv.TargetAssetID != assetID || pv.IntentNodeID != intentID {
		t.Fatalf("unexpected probe: %+v", pv)
	}
	for _, f := range pv.Findings {
		if f.FindingID == findingID {
			if f.Status != FindingConfirmed {
				t.Fatalf("finding status = %q, want %q", f.Status, FindingConfirmed)
			}
			return
		}
	}
	t.Fatalf("finding %d not assembled into probe: %+v", findingID, pv.Findings)
}

func TestSetSourceSinkResult(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("sink result", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	other, err := d.CreateTask("sink result other", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)

	taskNode, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "n"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	otherNode, err := d.Exploration(other.ExplorationID).AddIntent(map[string]any{"summary": "n"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	sink, err := d.RecordSourceSink(t.Context(), task.ID, 0, "qa", SourceSinkInput{SinkType: "idor", RoutePath: "/api/u/{id}", SourceRef: "s:2", Basis: "b", Confidence: "inferred", AuthGap: "partial"})
	if err != nil {
		t.Fatal(err)
	}
	fid, err := d.AddFinding(task.ID, taskNode, "idor", "IDOR", "high", "sum", "ev", "qa", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetSourceSinkResult(t.Context(), task.ID, sink.ID, "confirmed", &fid); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetSourceSink(t.Context(), sink.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != "confirmed" || got.FindingID == nil || *got.FindingID != fid {
		t.Fatalf("unexpected sink after result: %+v", got)
	}
	ofid, err := d.AddFinding(other.ID, otherNode, "idor", "x", "low", "s", "e", "qa", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := d.SetSourceSinkResult(t.Context(), task.ID, sink.ID, "refuted", &ofid); !errors.Is(err, ErrSourceSinkInvalid) {
		t.Fatalf("expected ErrSourceSinkInvalid for cross-task finding, got %v", err)
	}
	for _, status := range []string{"refuted", "ignored"} {
		if err := d.SetSourceSinkResult(t.Context(), task.ID, sink.ID, "confirmed", &fid); err != nil {
			t.Fatal(err)
		}
		if err := d.SetSourceSinkResult(t.Context(), task.ID, sink.ID, status, nil); err != nil {
			t.Fatal(err)
		}
		got, err := d.GetSourceSink(t.Context(), sink.ID)
		if err != nil {
			t.Fatal(err)
		}
		if got.Status != status || got.FindingID != nil {
			t.Fatalf("sink after %s without finding: %+v", status, got)
		}
	}
	if err := d.SetSourceSinkResult(t.Context(), task.ID, 999999, "confirmed", nil); !errors.Is(err, ErrSourceSinkNotFound) {
		t.Fatalf("expected ErrSourceSinkNotFound, got %v", err)
	}
}
