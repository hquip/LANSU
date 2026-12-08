package db

import (
	"fmt"
	"testing"
	"time"
)

// ProgressMetrics must dedupe repeat facts, exclude origin/dismissed facts, bucket
// findings by verification_state, and give no credit to dead-end findings.
func TestExplorationProgressMetrics(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("progress metrics", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)

	dup := fmt.Sprintf("duplicated fact %d", time.Now().UnixNano())
	for i := 0; i < 3; i++ { // 3 copies of the same summary → 1 distinct
		if _, err := es.AddNode(KindFact, map[string]any{"summary": dup}, 5, "confirmed", "worker", nil); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := es.AddNode(KindFact, map[string]any{"summary": "a distinct fact"}, 5, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := es.AddNode(KindFact, map[string]any{"summary": "dismissed noise"}, 5, "dismissed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	if _, err := es.AddNode(KindFact, map[string]any{"summary": "origin"}, 5, "origin", "worker", nil); err != nil {
		t.Fatal(err)
	}

	addFinding := func(nodeState, verState string) {
		nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": verState}, 5, nodeState, "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO findings(task_id,node_id,vulnclass,severity,summary,worker,verification_state) VALUES($1,$2,'access_control','low','s','worker',$3)`, task.ID, nodeID, verState); err != nil {
			t.Fatal(err)
		}
	}
	addFinding("candidate", "candidate")
	addFinding("candidate", "evidence_ready")
	addFinding("confirmed", "confirmed")
	addFinding("dismissed", "candidate")      // dismissed node → excluded
	addFinding("candidate", "false_positive") // dead end → no credit
	addFinding("candidate", "suppressed")     // known false positive → not a new finding

	p, err := es.ProgressMetrics(0)
	if err != nil {
		t.Fatal(err)
	}
	if p.DistinctFacts != 2 {
		t.Fatalf("DistinctFacts = %d, want 2", p.DistinctFacts)
	}
	if p.CandidateFindings != 1 || p.EvidenceReadyFindings != 1 || p.ConfirmedFindings != 1 {
		t.Fatalf("finding buckets = %+v, want candidate=1 evidence=1 confirmed=1", p)
	}
	if p.NewLiveFindings != 3 || p.MaxFindingID == 0 {
		t.Fatalf("NewLiveFindings = %d (cursor %d), want 3 live rows and a cursor", p.NewLiveFindings, p.MaxFindingID)
	}
	addFinding("candidate", "suppressed")
	addFinding("candidate", "candidate")
	next, err := es.ProgressMetrics(p.MaxFindingID)
	if err != nil {
		t.Fatal(err)
	}
	if next.NewLiveFindings != 1 || next.MaxFindingID <= p.MaxFindingID {
		t.Fatalf("after cursor: NewLiveFindings = %d (cursor %d), want 1 and an advanced cursor", next.NewLiveFindings, next.MaxFindingID)
	}

	addSigned := func(sigKey, assets string) {
		nodeID, err := es.AddNode(KindFinding, map[string]any{"summary": sigKey + assets}, 5, "candidate", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO findings(task_id,node_id,vulnclass,severity,summary,worker,verification_state,correlation_signature_key,asset_ids) VALUES($1,$2,'access_control','low','s','worker','candidate',$3,$4::jsonb)`, task.ID, nodeID, sigKey, assets); err != nil {
			t.Fatal(err)
		}
	}
	addSigned("sig-a", "[1]")
	first, err := es.ProgressMetrics(next.MaxFindingID)
	if err != nil {
		t.Fatal(err)
	}
	if first.NewLiveFindings != 1 {
		t.Fatalf("first signed finding: NewLiveFindings = %d, want 1", first.NewLiveFindings)
	}
	addSigned("sig-a", "[1]") // same finding reported under another intent → not new
	addSigned("sig-a", "[2]") // same route signature on another host → new
	repeat, err := es.ProgressMetrics(first.MaxFindingID)
	if err != nil {
		t.Fatal(err)
	}
	if repeat.NewLiveFindings != 1 {
		t.Fatalf("cross-intent repeat + other host: NewLiveFindings = %d, want 1", repeat.NewLiveFindings)
	}
}
