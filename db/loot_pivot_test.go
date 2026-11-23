package db

import (
	"fmt"
	"testing"
)

func TestDerivePivotCandidatesScopeEnforced(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()

	task, err := d.CreateTask("loot pivot", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	other, err := d.CreateTask("loot pivot other", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(other.ID)

	// Authorized assets of THIS task. service_type is constrained to http/other;
	// a data store is flagged via service_name.
	var redisID, webID, ipInID, ipOutID int64
	if err = d.QueryRow(`INSERT INTO assets(type,service_type,service_name,ip,port,url,task_ids) VALUES('service','other','redis','10.0.0.9',6379,$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("http://10.0.0.9:6379/pivot-%d", task.ID), task.ID).Scan(&redisID); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`INSERT INTO assets(type,service_type,url,task_ids) VALUES('service','http',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("http://web-%d.example/", task.ID), task.ID).Scan(&webID); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`INSERT INTO assets(type,ip,task_ids) VALUES('ip','10.0.0.5',ARRAY[$1]::bigint[]) RETURNING id`, task.ID).Scan(&ipInID); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`INSERT INTO assets(type,ip,task_ids) VALUES('ip','192.168.5.5',ARRAY[$1]::bigint[]) RETURNING id`, task.ID).Scan(&ipOutID); err != nil {
		t.Fatal(err)
	}
	// A data-store service that belongs ONLY to the other task (cross-task).
	var crossID int64
	if err = d.QueryRow(`INSERT INTO assets(type,service_type,service_name,ip,port,url,task_ids) VALUES('service','other','redis','10.9.9.9',6379,$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("http://10.9.9.9:6379/other-%d", other.ID), other.ID).Scan(&crossID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, []int64{redisID, webID, ipInID, ipOutID, crossID})

	if _, err = d.RecordLoot(t.Context(), task.ID, 0, "qa", LootInput{LootType: "db_credential", Label: "redis pass", Secret: map[string]string{"password": "fixture"}, Evidence: "fixture", Confidence: "observed"}); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RecordLoot(t.Context(), task.ID, 0, "qa", LootInput{LootType: "internal_cidr", Label: "internal net", Secret: map[string]string{"cidr": "10.0.0.0/24"}, Evidence: "fixture", Confidence: "observed"}); err != nil {
		t.Fatal(err)
	}

	cands, err := d.DerivePivotCandidates(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}

	targets := map[string][]int64{}
	for _, c := range cands {
		targets[c.PivotKind] = append(targets[c.PivotKind], c.TargetAssetID)
		if c.TargetAssetID == crossID {
			t.Fatalf("cross-task asset %d appeared as pivot candidate", crossID)
		}
	}
	// db_credential -> only the data-store service, not the plain web service.
	if got := targets["db_login"]; len(got) != 1 || got[0] != redisID {
		t.Fatalf("db_login candidates = %v, want [%d]", got, redisID)
	}
	// internal_cidr -> only the in-range IP, not the out-of-range one.
	if got := targets["internal_reach"]; len(got) != 1 || got[0] != ipInID {
		t.Fatalf("internal_reach candidates = %v, want [%d]", got, ipInID)
	}

	// Candidates never leak across tasks: the other task sees none of this
	// task's authorized assets.
	if _, err = d.RecordLoot(t.Context(), other.ID, 0, "qa", LootInput{LootType: "db_credential", Label: "x", Secret: map[string]string{"password": "p"}, Evidence: "f", Confidence: "observed"}); err != nil {
		t.Fatal(err)
	}
	otherCands, err := d.DerivePivotCandidates(t.Context(), other.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range otherCands {
		if c.TargetAssetID == redisID || c.TargetAssetID == ipInID {
			t.Fatalf("task asset leaked into other task's candidates: %d", c.TargetAssetID)
		}
	}
}

func TestDerivePivotCandidatesIncludesNamedApp(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("loot pivot app", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	var appID int64
	if err = d.QueryRow(`INSERT INTO assets(type,app_name,task_ids) VALUES('app',$1,ARRAY[$2]::bigint[]) RETURNING id`, "Authorized App", task.ID).Scan(&appID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, appID)
	if _, err = d.RecordLoot(t.Context(), task.ID, 0, "qa", LootInput{
		LootType: "access_key", Label: "app key",
		Secret:   map[string]string{"access_key_id": "id", "secret_access_key": "secret"},
		Evidence: "fixture", Confidence: "observed",
	}); err != nil {
		t.Fatal(err)
	}
	candidates, err := d.DerivePivotCandidates(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	for _, candidate := range candidates {
		if candidate.TargetAssetID == appID && candidate.PivotKind == "credential_reuse" {
			return
		}
	}
	t.Fatalf("named app asset %d was not returned as credential pivot: %+v", appID, candidates)
}

func TestLootPivotDispatchProvenanceAndChain(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer d.Close()
	task, err := d.CreateTask("loot chain", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)

	var assetID, secondAssetID int64
	if err = d.QueryRow(`INSERT INTO assets(type,service_type,url,task_ids) VALUES('service','http',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("http://admin-%d.example/", task.ID), task.ID).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`INSERT INTO assets(type,service_type,url,task_ids) VALUES('service','http',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("http://admin-second-%d.example/", task.ID), task.ID).Scan(&secondAssetID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=ANY($1::bigint[])`, []int64{assetID, secondAssetID})

	loot, err := d.RecordLoot(t.Context(), task.ID, 0, "qa", LootInput{LootType: "service_credential", Label: "admin cred", Secret: map[string]string{"password": "fixture"}, Evidence: "fixture", Confidence: "observed"})
	if err != nil {
		t.Fatal(err)
	}
	intentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "pivot fixture"}, 5, []int64{assetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	created, err := d.RecordPivotIntent(t.Context(), task.ID, loot.ID, assetID, intentID, "credential_reuse", "qa")
	if err != nil || !created {
		t.Fatalf("first RecordPivotIntent created=%v err=%v", created, err)
	}
	secondIntentID, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "second pivot fixture"}, 5, []int64{secondAssetID}, "planner")
	if err != nil {
		t.Fatal(err)
	}
	created, err = d.RecordPivotIntent(t.Context(), task.ID, loot.ID, secondAssetID, secondIntentID, "credential_reuse", "qa")
	if err != nil || !created {
		t.Fatalf("second RecordPivotIntent created=%v err=%v", created, err)
	}
	again, err := d.RecordPivotIntent(t.Context(), task.ID, loot.ID, assetID, intentID, "credential_reuse", "qa")
	if err != nil || again {
		t.Fatalf("dedup failed: created=%v err=%v", again, err)
	}
	pairs, err := d.ExistingPivotPairs(t.Context(), task.ID)
	if err != nil || !pairs[fmt.Sprintf("%d:%d", loot.ID, assetID)] {
		t.Fatalf("ExistingPivotPairs missing pair: %+v %v", pairs, err)
	}
	findingID, err := d.AddFinding(task.ID, intentID, "idor", "IDOR via reused cred", "high", "summary", "evidence", "qa", []int64{assetID})
	if err != nil {
		t.Fatal(err)
	}
	chains, err := d.AssembleLootChains(t.Context(), task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(chains) != 1 {
		t.Fatalf("expected 1 chain, got %d", len(chains))
	}
	ch := chains[0]
	if ch.LootID != loot.ID || len(ch.Pivots) != 2 {
		t.Fatalf("unexpected chain: %+v", ch)
	}
	pv := ch.Pivots[0]
	if pv.TargetAssetID != assetID || pv.IntentNodeID != intentID {
		t.Fatalf("unexpected pivot: %+v", pv)
	}
	for _, finding := range pv.Findings {
		if finding.FindingID == findingID {
			return
		}
	}
	t.Fatalf("finding %d not assembled into first pivot: %+v", findingID, pv.Findings)
}
