package db

import (
	"encoding/json"
	"testing"
)

func TestFindingReviewQueueLegacyArchiveRetryDefaults(t *testing.T) {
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
	task, err := d.CreateTask("legacy archive review queue", "fixture", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID); d.DeleteTask(task.ID) }()
	f, err := d.Exploration(task.ExplorationID).RecordFinding(t.Context(), RecordFindingInput{TaskID: task.ID, ExplorationID: task.ExplorationID, Summary: "legacy review", Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = d.Exec(`INSERT INTO finding_review_queue(finding_id,version) VALUES($1,1)`, f.FindingID); err != nil {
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
	if err = d.CompleteTaskArchive(archive.ID, snapshot, "/tmp/legacy-review-test.tar.zst", "fixture", 1, 1); err != nil {
		t.Fatal(err)
	}
	var rows []map[string]any
	if err = json.Unmarshal(snapshot.Tables["finding_review_queue"], &rows); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 1 {
		t.Fatalf("archived review queue rows = %d", len(rows))
	}
	for _, row := range rows {
		delete(row, "transient_retries")
		delete(row, "next_attempt_at")
	}
	snapshot.Tables["finding_review_queue"], _ = json.Marshal(rows)
	if _, err = d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = d.ClaimTaskArchiveJob(t.Context()); err != nil {
		t.Fatal(err)
	}
	if _, err = d.RestoreTaskArchive(archive.ID, snapshot, 0); err != nil {
		t.Fatal(err)
	}
	var retries int
	var hasNextAttempt bool
	if err = d.QueryRow(`SELECT transient_retries,next_attempt_at IS NOT NULL FROM finding_review_queue WHERE finding_id=$1`, f.FindingID).Scan(&retries, &hasNextAttempt); err != nil {
		t.Fatal(err)
	}
	if retries != 0 || hasNextAttempt {
		t.Fatalf("retries=%d next_attempt=%v", retries, hasNextAttempt)
	}
}
