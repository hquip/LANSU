package db

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func testLootInput() LootInput {
	return LootInput{LootType: "db_credential", Label: "local database", Secret: map[string]string{"username": "qa", "password": "fixture-pass"}, Evidence: "local fixture config", Confidence: "observed"}
}

func TestNormalizeLootValidation(t *testing.T) {
	cases := []LootInput{
		{LootType: "access_key", Label: "key", Secret: map[string]string{"access_key_id": "id"}, Evidence: "fixture", Confidence: "observed"},
		{LootType: "jwt_secret", Label: "jwt", Secret: map[string]string{"secret": "x", "unknown": "y"}, Evidence: "fixture", Confidence: "observed"},
		{LootType: "db_credential", Label: "db", Secret: map[string]string{"password": "x"}, Evidence: "fixture", Confidence: "inferred", Status: "verified"},
		{LootType: "internal_cidr", Label: "net", Secret: map[string]string{"cidr": "not-cidr"}, Evidence: "fixture", Confidence: "observed"},
		{LootType: "ssrf_entry", Label: "ssrf", Secret: map[string]string{"url": "file:///etc/passwd"}, Evidence: "fixture", Confidence: "observed"},
	}
	for _, in := range cases {
		if _, err := NormalizeLoot(in); !errors.Is(err, ErrLootInvalid) {
			t.Fatalf("accepted invalid loot: %+v (%v)", in, err)
		}
	}
	in := testLootInput()
	in.AssetIDs = []int64{2, 1, 2}
	got, err := NormalizeLoot(in)
	if err != nil || got.Status != "unverified" || len(got.AssetIDs) != 2 || got.AssetIDs[0] != 1 {
		t.Fatalf("normalization failed: %+v %v", got, err)
	}
}

func TestLootRecordDedupOwnershipAndList(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	first, err := d.CreateTask("loot source", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(first.ID)
	second, err := d.CreateTask("loot unrelated", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(second.ID)
	node, err := d.Exploration(first.ExplorationID).AddIntent(map[string]any{"summary": "loot fixture"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	in := testLootInput()
	item, err := d.RecordLoot(t.Context(), first.ID, node, "worker-qa", in)
	if err != nil {
		t.Fatal(err)
	}
	again, err := d.RecordLoot(t.Context(), first.ID, node, "worker-qa", in)
	if err != nil || again.ID != item.ID {
		t.Fatalf("dedup failed: %+v %v", again, err)
	}
	if _, err = d.RecordLoot(t.Context(), second.ID, node, "qa", in); !errors.Is(err, ErrLootInvalid) {
		t.Fatalf("cross-task node accepted: %v", err)
	}
	page, err := d.ListLoot(t.Context(), LootFilter{TaskID: first.ID})
	if err != nil || page.Total != 1 || page.Counts["db_credential"] != 1 || page.Items[0].Secret["password"] != "fixture-pass" {
		t.Fatalf("loot list failed: %+v %v", page, err)
	}
	if err = d.UpdateLootStatus(t.Context(), second.ID, item.ID, "verified"); !errors.Is(err, ErrLootNotFound) {
		t.Fatalf("cross-task mutation accepted: %v", err)
	}
	if err = d.UpdateLootStatus(t.Context(), first.ID, item.ID, "verified"); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RecordLoot(t.Context(), first.ID, node, "qa", in); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetLoot(t.Context(), item.ID)
	if err != nil || got.Status != "verified" {
		t.Fatalf("duplicate reset triage: %+v %v", got, err)
	}
	page, err = d.ListLoot(t.Context(), LootFilter{TaskID: second.ID})
	if err != nil || page.Total != 0 {
		t.Fatalf("unrelated task sees loot: %+v %v", page, err)
	}
	if _, err = d.Exec(`INSERT INTO task_relations(task_id,source_task_id) VALUES($1,$2)`, second.ID, first.ID); err != nil {
		t.Fatal(err)
	}
	page, err = d.ListLoot(t.Context(), LootFilter{TaskID: second.ID})
	if err != nil || page.Total != 1 || !page.Items[0].Inherited {
		t.Fatalf("inheritance failed: %+v %v", page, err)
	}
	if err = d.UpdateLootStatus(t.Context(), first.ID, item.ID, "bad"); !errors.Is(err, ErrLootInvalid) {
		t.Fatal(err)
	}
	var firstAsset, secondAsset int64
	if err = d.QueryRow(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("loot-first-%d.example", first.ID), first.ID).Scan(&firstAsset); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`INSERT INTO assets(type,domain,task_ids) VALUES('subdomain',$1,ARRAY[$2]::bigint[]) RETURNING id`, fmt.Sprintf("loot-second-%d.example", second.ID), second.ID).Scan(&secondAsset); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=ANY($1::bigint[])`, []int64{firstAsset, secondAsset})
	assetInput := testLootInput()
	assetInput.AssetIDs = []int64{firstAsset}
	if _, err = d.RecordLoot(t.Context(), first.ID, 0, "qa", assetInput); err != nil {
		t.Fatalf("authorized asset rejected: %v", err)
	}
	assetInput.AssetIDs = []int64{secondAsset}
	if _, err = d.RecordLoot(t.Context(), first.ID, 0, "qa", assetInput); !errors.Is(err, ErrLootInvalid) {
		t.Fatalf("foreign asset accepted: %v", err)
	}
	var firstFinding, secondFinding int64
	if err = d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name) VALUES($1,'loot-test','first') RETURNING id`, first.ID).Scan(&firstFinding); err != nil {
		t.Fatal(err)
	}
	if err = d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name) VALUES($1,'loot-test','second') RETURNING id`, second.ID).Scan(&secondFinding); err != nil {
		t.Fatal(err)
	}
	findingInput := testLootInput()
	findingInput.FindingID = &firstFinding
	if _, err = d.RecordLoot(t.Context(), first.ID, 0, "qa", findingInput); err != nil {
		t.Fatalf("authorized finding rejected: %v", err)
	}
	findingInput.FindingID = &secondFinding
	if _, err = d.RecordLoot(t.Context(), first.ID, 0, "qa", findingInput); !errors.Is(err, ErrLootInvalid) {
		t.Fatalf("foreign finding accepted: %v", err)
	}
	if strings.TrimSpace(got.Label) == "" {
		t.Fatal("missing label")
	}
}

func TestLootDedupPreservesObservedEvidenceAndAttachesFinding(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("loot dedup", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	observed := testLootInput()
	observed.Evidence = "observed fixture evidence"
	item, err := d.RecordLoot(t.Context(), task.ID, 0, "worker-qa", observed)
	if err != nil {
		t.Fatal(err)
	}
	inferred := observed
	inferred.Evidence = "inferred duplicate evidence"
	inferred.Confidence = "inferred"
	if _, err = d.RecordLoot(t.Context(), task.ID, 0, "worker-qa", inferred); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetLoot(t.Context(), item.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Evidence != observed.Evidence || got.Confidence != "observed" {
		t.Fatalf("inferred duplicate replaced observed provenance: %+v", got)
	}
	var findingID int64
	if err = d.QueryRow(`INSERT INTO findings(task_id,vulnclass,name) VALUES($1,'loot-dedup','fixture') RETURNING id`, task.ID).Scan(&findingID); err != nil {
		t.Fatal(err)
	}
	withFinding := observed
	withFinding.FindingID = &findingID
	if _, err = d.RecordLoot(t.Context(), task.ID, 0, "worker-qa", withFinding); err != nil {
		t.Fatal(err)
	}
	got, err = d.GetLoot(t.Context(), item.ID)
	if err != nil || got.FindingID == nil || *got.FindingID != findingID {
		t.Fatalf("duplicate did not attach finding: %+v %v", got, err)
	}
}

func TestLootDedupRefreshesProvenanceWhileUnverified(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	task, err := d.CreateTask("loot provenance", "test", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	n1, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "first"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	n2, err := d.Exploration(task.ExplorationID).AddIntent(map[string]any{"summary": "second"}, 5, nil, "qa")
	if err != nil {
		t.Fatal(err)
	}
	first := testLootInput()
	first.Evidence = "first evidence"
	item, err := d.RecordLoot(t.Context(), task.ID, n1, "worker-1", first)
	if err != nil {
		t.Fatal(err)
	}
	second := first
	second.Evidence = "second evidence"
	if _, err = d.RecordLoot(t.Context(), task.ID, n2, "worker-2", second); err != nil {
		t.Fatal(err)
	}
	got, err := d.GetLoot(t.Context(), item.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Evidence != "second evidence" {
		t.Fatalf("evidence = %q, want refreshed to second", got.Evidence)
	}
	if got.Worker != "worker-2" {
		t.Fatalf("worker = %q, want worker-2 consistent with refreshed evidence", got.Worker)
	}
	if got.NodeID == nil || *got.NodeID != n2 {
		t.Fatalf("node_id = %v, want %d consistent with refreshed evidence", got.NodeID, n2)
	}
}
