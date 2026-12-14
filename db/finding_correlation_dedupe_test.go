package db

import (
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"sync"
	"testing"
)

func correlationProof(t *testing.T, url, source string) PreparedTrafficEvidence {
	t.Helper()
	s := TrafficEvidenceSnapshot{SourceTrafficID: source, URL: url, Method: "GET", Status: 200, ContentType: "text/html",
		ReqHash: strings.Repeat("1", 64), RespHash: strings.Repeat("2", 64), ReqLen: 10, RespLen: 20}.Normalize()
	s.ID = TrafficSnapshotID(s)
	return PreparedTrafficEvidence{Ref: TrafficRef{TrafficID: source, Role: "proof", Note: "dup proof"}, Snapshot: s}
}

func recordCorrelationTx(t *testing.T, d *DB, in RecordFindingInput, prepared []PreparedTrafficEvidence) *RecordedFinding {
	t.Helper()
	var out *RecordedFinding
	if err := d.WithEvidenceTx(t.Context(), func(tx *sql.Tx) error {
		var err error
		out, err = RecordFindingTx(t.Context(), tx, in, prepared)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	return out
}

func taskFindingCount(t *testing.T, d *DB, taskID int64) int {
	t.Helper()
	var n int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, taskID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

// Concurrent workers reporting the same vulnerability with different titles,
// evidence and intents (distinct idempotency keys) must share one finding.
func TestRecordFindingCorrelationDedupeConcurrentWorkers(t *testing.T) {
	d, task, legacy := caseTestDB(t)
	base := findingSignatureFixture(t, d, task)
	base.VulnClass, base.Signature = "sqli", FindingSignatureInput{Endpoint: "https://shop.example/product?id=1", Method: "GET", ParamLocation: "query", ParamName: "id", AuthBoundary: "anonymous"}
	var inputs []RecordFindingInput
	for w := 1; w <= 3; w++ {
		for r := 0; r < 3; r++ {
			in := base
			in.IntentID = findingSignatureFixture(t, d, task).IntentID
			in.Worker, in.Name, in.Evidence = fmt.Sprintf("work#%d", w), fmt.Sprintf("SQLi #%d-%d", w, r), fmt.Sprintf("poc %d-%d", w, r)
			inputs = append(inputs, in)
		}
	}
	results := make([]*RecordedFinding, len(inputs))
	errs := make([]error, len(inputs))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range inputs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			results[i], errs[i] = d.Exploration(task.ExplorationID).RecordFinding(t.Context(), inputs[i])
		}(i)
	}
	close(start)
	wg.Wait()
	created := 0
	for i, got := range results {
		if errs[i] != nil {
			t.Fatal(errs[i])
		}
		if got.FindingID != results[0].FindingID || got.NodeID != results[0].NodeID {
			t.Fatalf("duplicate finding created: %+v vs %+v", got, results[0])
		}
		if !got.CorrelationHit && !got.IdempotentHit {
			created++
		}
	}
	if created != 1 {
		t.Fatalf("created %d findings", created)
	}
	if n := taskFindingCount(t, d, task.ID); n != len(legacy)+1 {
		t.Fatalf("task findings=%d want %d", n, len(legacy)+1)
	}
}

func TestRecordFindingCorrelationKeepsConfirmedAndEvidence(t *testing.T) {
	d, task, _ := caseTestDB(t)
	in := findingSignatureFixture(t, d, task)
	first := recordCorrelationTx(t, d, in, nil)
	if _, err := d.Exec(`UPDATE findings SET verification_state='confirmed' WHERE id=$1`, first.FindingID); err != nil {
		t.Fatal(err)
	}
	var beforeVersion int64
	if err := d.QueryRow(`SELECT evidence_version FROM findings WHERE id=$1`, first.FindingID).Scan(&beforeVersion); err != nil {
		t.Fatal(err)
	}
	dup := in
	dup.IntentID, dup.Worker, dup.Name, dup.Evidence = findingSignatureFixture(t, d, task).IntentID, "work#3", "Other title", "later candidate poc"
	got := recordCorrelationTx(t, d, dup, []PreparedTrafficEvidence{correlationProof(t, "https://alpha.example/orders/7", fmt.Sprintf("tr-confirmed-%d", task.ID))})
	if !got.CorrelationHit || got.FindingID != first.FindingID || got.VerificationState != "confirmed" || len(got.Traffic.Bindings) != 0 {
		t.Fatalf("confirmed finding changed by later candidate: %+v", got)
	}
	f, err := d.GetFinding(first.FindingID)
	if err != nil || f.VerificationState != "confirmed" || f.Evidence != in.Evidence || f.Name != in.Name {
		t.Fatalf("original mutated: %+v %v", f, err)
	}
	var afterVersion int64
	if err := d.QueryRow(`SELECT evidence_version FROM findings WHERE id=$1`, first.FindingID).Scan(&afterVersion); err != nil || afterVersion != beforeVersion {
		t.Fatalf("evidence_version %d -> %d (%v)", beforeVersion, afterVersion, err)
	}
}

func TestRecordFindingCorrelationSurvivesSourceIntentDeletion(t *testing.T) {
	d, task, _ := caseTestDB(t)
	in := findingSignatureFixture(t, d, task)
	first := recordCorrelationTx(t, d, in, nil)
	dup := in
	dup.IntentID = findingSignatureFixture(t, d, task).IntentID
	proof := correlationProof(t, "https://alpha.example/orders/9", fmt.Sprintf("tr-shared-%d", task.ID))
	for range 2 {
		got := recordCorrelationTx(t, d, dup, []PreparedTrafficEvidence{proof})
		if !got.CorrelationHit || got.FindingID != first.FindingID {
			t.Fatalf("expected shared finding: %+v", got)
		}
	}
	if _, err := d.Exploration(task.ExplorationID).CancelIntent(in.IntentID); err != nil {
		t.Fatal(err)
	}
	f, err := d.GetFinding(first.FindingID)
	if err != nil || f == nil || f.NodeID == nil || *f.NodeID != first.NodeID {
		t.Fatalf("shared finding was lost after deleting original intent: %+v %v", f, err)
	}
	var edges, bindings int
	if err := d.QueryRow(`SELECT
(SELECT count(*) FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4),
(SELECT count(*) FROM finding_traffic_bindings WHERE finding_id=$5)`, task.ExplorationID, dup.IntentID, RelYields, first.NodeID, first.FindingID).
		Scan(&edges, &bindings); err != nil || edges != 1 || bindings != 1 {
		t.Fatalf("shared finding provenance: edges=%d bindings=%d err=%v", edges, bindings, err)
	}
}

func TestRecordFindingCorrelationCannotResubmitConfirmedValidation(t *testing.T) {
	d, task, _ := caseTestDB(t)
	in := findingSignatureFixture(t, d, task)
	first := recordCorrelationTx(t, d, in, nil)
	confirmNotificationFixture(t, d, first.FindingID)
	dup := in
	dup.Worker = "another worker"
	got := recordCorrelationTx(t, d, dup, nil)
	if !got.CorrelationHit || got.VerificationState != "confirmed" || got.FindingID != first.FindingID {
		t.Fatalf("expected confirmed correlation hit: %+v", got)
	}
	before, err := d.FindingVerification(t.Context(), got.FindingID)
	if err != nil || before.Validation == nil {
		t.Fatalf("missing validation: %+v %v", before, err)
	}
	v := *before.Validation
	v.Version, v.EvidenceVersion = before.Version, before.EvidenceVersion
	v.Observed = "different submission"
	if err := d.SubmitFindingValidation(t.Context(), got.FindingID, v, nil); !errors.Is(err, ErrFindingAlreadyConfirmed) {
		t.Fatalf("resubmission error = %v", err)
	}
	after, err := d.FindingVerification(t.Context(), got.FindingID)
	if err != nil || !reflect.DeepEqual(before, after) {
		t.Fatalf("resubmission changed verification: before=%+v after=%+v err=%v", before, after, err)
	}
	var queueState string
	if err := d.QueryRow(`SELECT state FROM finding_review_queue WHERE finding_id=$1`, got.FindingID).Scan(&queueState); err != nil || queueState != "completed" {
		t.Fatalf("resubmission changed review queue: state=%s err=%v", queueState, err)
	}
}

func TestRecordFindingCorrelationCandidateGainsTraffic(t *testing.T) {
	d, task, _ := caseTestDB(t)
	in := findingSignatureFixture(t, d, task)
	first := recordCorrelationTx(t, d, in, nil)
	dup := in
	dup.IntentID, dup.Worker = findingSignatureFixture(t, d, task).IntentID, "work#2"
	got := recordCorrelationTx(t, d, dup, []PreparedTrafficEvidence{correlationProof(t, "https://alpha.example/orders/9", fmt.Sprintf("tr-candidate-%d", task.ID))})
	if !got.CorrelationHit || got.FindingID != first.FindingID || got.VerificationState != "candidate" || len(got.Traffic.Bindings) != 1 {
		t.Fatalf("candidate did not absorb duplicate evidence: %+v", got)
	}
	if _, err := d.Exec(`INSERT INTO finding_validations(finding_id,version,evidence_version,payload,snapshots,fingerprint)
SELECT id,1,evidence_version,'{}','[]','fp' FROM findings WHERE id=$1`, first.FindingID); err != nil {
		t.Fatal(err)
	}
	again := dup
	again.Worker = "work#3"
	got = recordCorrelationTx(t, d, again, []PreparedTrafficEvidence{correlationProof(t, "https://alpha.example/orders/10", fmt.Sprintf("tr-validated-%d", task.ID))})
	if !got.CorrelationHit || len(got.Traffic.Bindings) != 1 {
		t.Fatalf("submitted validation staled by duplicate evidence: %+v", got)
	}
}

func TestRecordFindingCorrelationDoesNotMergeDistinct(t *testing.T) {
	d, task, _ := caseTestDB(t)
	in := findingSignatureFixture(t, d, task)
	first := recordCorrelationTx(t, d, in, nil)
	for name, change := range map[string]func(*RecordFindingInput){
		"class":    func(v *RecordFindingInput) { v.VulnClass = "sqli" },
		"host":     func(v *RecordFindingInput) { v.Signature.Endpoint = "https://beta.example/orders/42" },
		"param":    func(v *RecordFindingInput) { v.Signature.ParamName = "userId" },
		"boundary": func(v *RecordFindingInput) { v.Signature.AuthBoundary = "admin" },
		"method":   func(v *RecordFindingInput) { v.Signature.Method = "POST" },
	} {
		t.Run(name, func(t *testing.T) {
			v := in
			v.Worker = "other-" + name
			change(&v)
			if got := recordCorrelationTx(t, d, v, nil); got.CorrelationHit || got.FindingID == first.FindingID {
				t.Fatalf("distinct vulnerability merged: %+v", got)
			}
		})
	}
	t.Run("no signature key", func(t *testing.T) {
		v := in
		v.Signature.AuthBoundary = ""
		w := v
		w.Worker = "second worker"
		a, b := recordCorrelationTx(t, d, v, nil), recordCorrelationTx(t, d, w, nil)
		if a.CorrelationHit || b.CorrelationHit || a.FindingID == b.FindingID {
			t.Fatalf("unsigned findings merged: %+v %+v", a, b)
		}
	})
	t.Run("other task", func(t *testing.T) {
		other, err := d.CreateTask("correlation other task", "goal", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM findings WHERE task_id=$1`, other.ID); _ = d.DeleteTask(other.ID) })
		v := findingSignatureFixture(t, d, other)
		if got := recordCorrelationTx(t, d, v, nil); got.CorrelationHit || got.FindingID == first.FindingID {
			t.Fatalf("cross-task merge: %+v", got)
		}
	})
}

func TestRecordFindingCorrelationSkipsUnsuppressedFalsePositive(t *testing.T) {
	d, task, _ := caseTestDB(t)
	in := findingSignatureFixture(t, d, task)
	rejected := recordCorrelationTx(t, d, in, nil)
	if _, err := d.Exec(`UPDATE findings SET verification_state='false_positive',status='false_positive' WHERE id=$1`, rejected.FindingID); err != nil {
		t.Fatal(err)
	}
	dup := in
	dup.IntentID, dup.Worker, dup.Evidence = findingSignatureFixture(t, d, task).IntentID, "work#2", "fresh proof"
	fresh := recordCorrelationTx(t, d, dup, []PreparedTrafficEvidence{correlationProof(t, "https://alpha.example/orders/7", fmt.Sprintf("tr-fp-%d", task.ID))})
	if fresh.CorrelationHit || fresh.IdempotentHit || fresh.FindingID == rejected.FindingID || len(fresh.Traffic.Bindings) != 1 {
		t.Fatalf("false positive swallowed fresh evidence: %+v", fresh)
	}
	if _, err := d.Exec(`UPDATE findings SET verification_state='false_positive',status='false_positive' WHERE id=$1`, fresh.FindingID); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO finding_suppressions(finding_id,task_id,fingerprint,reason,expires_at) VALUES($1,$2,'fp','known noise',now()+interval '1 day')`, rejected.FindingID, task.ID); err != nil {
		t.Fatal(err)
	}
	again := in
	again.IntentID, again.Worker = findingSignatureFixture(t, d, task).IntentID, "work#3"
	got := recordCorrelationTx(t, d, again, nil)
	if !got.CorrelationHit || got.FindingID != rejected.FindingID || got.VerificationState != "false_positive" {
		t.Fatalf("suppressed false positive should stay canonical: %+v", got)
	}
}
