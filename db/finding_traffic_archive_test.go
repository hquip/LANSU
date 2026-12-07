package db

import (
	"encoding/json"
	"fmt"
	"testing"
)

func TestFindingEvidenceLockNamespace(t *testing.T) {
	for _, reserved := range []int64{7337741001, 7337741002, 7337741003} {
		if findingEvidenceLockKey == reserved {
			t.Fatal("evidence lock collides with migration/test/company lock")
		}
	}
}

func TestFindingTrafficLegacyArchiveDefaults(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	if err = d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err = d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}
	for _, version := range []int{1, 2} {
		t.Run(fmt.Sprint(version), func(t *testing.T) {
			task, err := d.CreateTask("legacy archive evidence defaults", "fixture", nil, 0, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer func() { d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID); d.DeleteTask(task.ID) }()
			f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "legacy", Severity: "low"})
			if err != nil {
				t.Fatal(err)
			}
			if err = d.SetPaused(task.ID, true); err != nil {
				t.Fatal(err)
			}
			archive, err := d.QueueTaskArchive(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			snapshot, err := d.SnapshotTaskArchive(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err = d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/legacy-test.tar.zst", "fixture", 1, 1); err != nil {
				t.Fatal(err)
			}
			snapshot.FormatVersion = version
			delete(snapshot.Tables, "finding_traffic_bindings")
			delete(snapshot.Tables, "traffic_evidence_snapshots")
			var rows []map[string]any
			if err = json.Unmarshal(snapshot.Tables["findings"], &rows); err != nil {
				t.Fatal(err)
			}
			for _, row := range rows {
				delete(row, "evidence_version")
				delete(row, "report_evidence_version")
			}
			snapshot.Tables["findings"], _ = json.Marshal(rows)
			if _, err = d.QueueTaskArchiveRestore(archive.ID); err != nil {
				t.Fatal(err)
			}
			if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err = d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
				t.Fatal(err)
			}
			got, err := d.GetFindingTraffic(t.Context(), f.FindingID)
			if err != nil {
				t.Fatal(err)
			}
			if got.Version != 0 || got.ReportVersion != 0 || len(got.Bindings) != 0 {
				t.Fatal(got)
			}
		})
	}
}

func TestFindingSignatureArchiveRoundTripAndLegacy(t *testing.T) {
	for _, legacy := range []bool{false, true} {
		t.Run(fmt.Sprintf("legacy=%t", legacy), func(t *testing.T) {
			d, task, _ := caseTestDB(t)
			if err := d.EnsureLLMRecordsTable(); err != nil {
				t.Fatal(err)
			}
			if err := d.EnsureLLMUsageTable(); err != nil {
				t.Fatal(err)
			}
			in := findingSignatureFixture(t, d, task)
			record := func() *RecordedFinding {
				t.Helper()
				f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), in)
				if err != nil {
					t.Fatal(err)
				}
				return f
			}
			first := record()
			var before string
			if err := d.QueryRow(`SELECT idempotency_key FROM findings WHERE id=$1`, first.FindingID).Scan(&before); err != nil || before == "" {
				t.Fatalf("missing original retry key: %v", err)
			}
			if err := d.SetPaused(task.ID, true); err != nil {
				t.Fatal(err)
			}
			archive, err := d.QueueTaskArchive(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID) })
			if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			snapshot, err := d.SnapshotTaskArchive(task.ID)
			if err != nil {
				t.Fatal(err)
			}
			if err := d.CompleteTaskArchive(archive.ID, snapshot, "signature-fixture.tar.zst", "fixture", 1, 1); err != nil {
				t.Fatal(err)
			}
			if legacy {
				rows, err := decodeArchiveRows(snapshot.Tables["findings"])
				if err != nil {
					t.Fatal(err)
				}
				for _, row := range rows {
					for _, key := range []string{"idempotency_key", "signature_version", "signature_endpoint", "signature_method", "signature_path",
						"signature_param_location", "signature_param_name", "signature_auth_boundary", "correlation_signature_key",
						"signature_infer_endpoint", "signature_submitted_method"} {
						delete(row, key)
					}
				}
				snapshot.Tables["findings"], _ = json.Marshal(rows)
			}
			if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := d.ClaimTaskArchiveJob(t.Context()); err != nil {
				t.Fatal(err)
			}
			if _, err := d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
				t.Fatal(err)
			}
			if err := d.CompleteTaskArchiveRestore(archive.ID); err != nil {
				t.Fatal(err)
			}
			var after, path string
			if err := d.QueryRow(`SELECT COALESCE(idempotency_key,''),COALESCE(signature_path,'') FROM findings WHERE id=$1`, first.FindingID).Scan(&after, &path); err != nil {
				t.Fatal(err)
			}
			retry := record()
			if legacy {
				if after != "" || path != "" || retry.IdempotentHit || retry.FindingID == first.FindingID {
					t.Fatalf("legacy observation was backfilled or collapsed: %q %q %+v", after, path, retry)
				}
			} else if after != before || path != "/orders/{id}" || !retry.IdempotentHit || retry.FindingID != first.FindingID || retry.NodeID != first.NodeID {
				t.Fatalf("archive lost signature or retry identity: matching key=%t, path=%q, finding=%+v", after == before, path, retry)
			}
		})
	}
}
