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
