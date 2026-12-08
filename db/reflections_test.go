package db

import (
	"encoding/json"
	"testing"
)

func mustJSON(v any) json.RawMessage {
	b, _ := json.Marshal(v)
	return b
}

func TestComputeBranchHealthAndResolveRoot(t *testing.T) {
	// Graph topology:
	// origin(1) -> rootIntentA(10) -> factA1(11) -> childA2(12, exhausted) -> factA2(13) -> childA3(14, done + waf reflection) -> childA4(15, open)
	// origin(1) -> rootIntentB(20, done) -> findingB1(21) -> childB2(22, open)
	// origin(1) -> rootIntentC(30, blocked) -> childC2(31, blocked) -> childC3(32, open) (2 stalls => cooling for limit=3)
	rootA := int64(10)
	i14 := int64(14)
	g := &branchGraphData{
		nodes: map[int64]*Node{
			1:  {ID: 1, Kind: KindFact, State: StateOrigin},
			10: {ID: 10, Kind: KindIntent, State: "exhausted", Payload: mustJSON(map[string]any{"summary": "Branch A SQLi"})},
			11: {ID: 11, Kind: KindFact, State: "confirmed"},
			12: {ID: 12, Kind: KindIntent, State: "exhausted", Payload: mustJSON(map[string]any{"summary": "Branch A retry"})},
			13: {ID: 13, Kind: KindFact, State: "confirmed"},
			14: {ID: 14, Kind: KindIntent, State: "done", Payload: mustJSON(map[string]any{"summary": "Branch A WAF"})},
			15: {ID: 15, Kind: KindIntent, State: "open", Priority: 6, Payload: mustJSON(map[string]any{"summary": "Branch A queued"})},

			20: {ID: 20, Kind: KindIntent, State: "done", Payload: mustJSON(map[string]any{"summary": "Branch B Auth"})},
			21: {ID: 21, Kind: KindFinding, State: "candidate"},
			22: {ID: 22, Kind: KindIntent, State: "open", Priority: 5, Payload: mustJSON(map[string]any{"summary": "Branch B exploit"})},

			30: {ID: 30, Kind: KindIntent, State: "blocked", Payload: mustJSON(map[string]any{"summary": "Branch C SSRF"})},
			31: {ID: 31, Kind: KindIntent, State: "blocked", Payload: mustJSON(map[string]any{"summary": "Branch C retry"})},
			32: {ID: 32, Kind: KindIntent, State: "open", Priority: 5, Payload: mustJSON(map[string]any{"summary": "Branch C queued"})},
		},
		parents: map[int64][]int64{
			10: {1},
			11: {10},
			12: {11},
			13: {12},
			14: {13},
			15: {13},
			20: {1},
			21: {20},
			22: {21},
			30: {1},
			31: {30},
			32: {31},
		},
		yields: map[int64][]int64{
			10: {11},
			12: {13},
			14: {},
			20: {21},
		},
		reflections: []Reflection{
			{ID: 1, IntentID: &i14, BranchRootID: &rootA, Category: "waf_blocked", RootCause: "Cloudflare 403", Active: true},
		},
	}

	if got := g.resolveBranchRoot(15); got != 10 {
		t.Fatalf("expected branch root of 15 to be 10, got %d", got)
	}
	if got := g.resolveBranchRoot(22); got != 20 {
		t.Fatalf("expected branch root of 22 to be 20, got %d", got)
	}

	health := computeBranchHealth(g, 3)
	if len(health) != 3 {
		t.Fatalf("expected 3 branches, got %d", len(health))
	}
	byRoot := map[int64]BranchHealth{}
	for _, bh := range health {
		byRoot[bh.RootIntentID] = bh
	}

	if byRoot[10].Status != "pruned" || byRoot[10].ConsecutiveStalls != 3 {
		t.Fatalf("expected branch 10 pruned with 3 stalls, got %+v", byRoot[10])
	}
	if byRoot[30].Status != "cooling" || byRoot[30].ConsecutiveStalls != 2 {
		t.Fatalf("expected branch 30 cooling with 2 stalls, got %+v", byRoot[30])
	}
	if byRoot[20].Status != "productive" || byRoot[20].FindingsYielded != 1 {
		t.Fatalf("expected branch 20 productive with 1 finding, got %+v", byRoot[20])
	}
}

func TestResolveBranchRootPrefersNearestCausalAncestor(t *testing.T) {
	// Intent 300 derives directly from fact 201 (branch root 20, distance 2),
	// while also referencing a deep historical fact 12 from early root 4 (distance 4).
	// It must stay on branch 20 instead of collapsing onto branch 4.
	g := &branchGraphData{
		nodes: map[int64]*Node{
			1:   {ID: 1, Kind: KindFact, State: StateOrigin},
			4:   {ID: 4, Kind: KindIntent, State: "exhausted"},
			10:  {ID: 10, Kind: KindFact, State: "confirmed"},
			11:  {ID: 11, Kind: KindIntent, State: "exhausted"},
			12:  {ID: 12, Kind: KindFact, State: "confirmed"},
			20:  {ID: 20, Kind: KindIntent, State: "done"},
			201: {ID: 201, Kind: KindFact, State: "confirmed"},
			300: {ID: 300, Kind: KindIntent, State: "open"},
		},
		parents: map[int64][]int64{
			4:   {1},
			10:  {4},
			11:  {10},
			12:  {11},
			20:  {1},
			201: {20},
			300: {12, 201},
		},
		yields: map[int64][]int64{
			4:  {10},
			11: {12},
			20: {201},
		},
	}
	if got := g.resolveBranchRoot(300); got != 20 {
		t.Fatalf("expected nearest branch root 20, got %d", got)
	}
}

func TestBranchWithFindingStillPrunesAfterDoubleStallLimit(t *testing.T) {
	// Branch 20 yielded a finding early, then stalled for 6 consecutive intents
	// (2 * stallLimit where stallLimit=3). It must transition to pruned instead
	// of remaining permanently immune to stop-loss.
	g := &branchGraphData{
		nodes: map[int64]*Node{
			1:  {ID: 1, Kind: KindFact, State: StateOrigin},
			20: {ID: 20, Kind: KindIntent, State: "done"},
			21: {ID: 21, Kind: KindFinding, State: "candidate"},
			22: {ID: 22, Kind: KindIntent, State: "exhausted"},
			23: {ID: 23, Kind: KindIntent, State: "blocked"},
			24: {ID: 24, Kind: KindIntent, State: "exhausted"},
			25: {ID: 25, Kind: KindIntent, State: "blocked"},
			26: {ID: 26, Kind: KindIntent, State: "exhausted"},
			27: {ID: 27, Kind: KindIntent, State: "exhausted"},
		},
		parents: map[int64][]int64{
			20: {1},
			21: {20},
			22: {20},
			23: {22},
			24: {23},
			25: {24},
			26: {25},
			27: {26},
		},
		yields: map[int64][]int64{
			20: {21},
		},
	}
	health := computeBranchHealth(g, 3)
	if len(health) != 1 || health[0].Status != "pruned" || health[0].ConsecutiveStalls != 6 {
		t.Fatalf("expected finding branch to prune after 2x stall limit, got %+v", health)
	}
}

// TestBranchValueWeightsEvidenceQualityAndDedup verifies branch value is a
// quality-weighted, signature-deduped sum: confirmed/evidence_ready findings carry
// their P0-1 weight, duplicate signatures collapse to the best state, dismissed/
// suppressed/false_positive findings earn ~0, and distinct facts + attack surface
// contribute. It also checks branches order by value within the same status.
func TestBranchValueWeightsEvidenceQualityAndDedup(t *testing.T) {
	g := &branchGraphData{
		nodes: map[int64]*Node{
			1: {ID: 1, Kind: KindFact, State: StateOrigin},

			// Branch 10: one confirmed finding reported twice under one signature.
			10: {ID: 10, Kind: KindIntent, State: "done", Payload: mustJSON(map[string]any{"summary": "A"})},
			11: {ID: 11, Kind: KindFinding, State: "confirmed"},
			13: {ID: 13, Kind: KindFinding, State: "candidate"},
			12: {ID: 12, Kind: KindIntent, State: "open", Priority: 5},

			// Branch 20: only dead-end findings (dismissed/suppressed/false_positive).
			20: {ID: 20, Kind: KindIntent, State: "done", Payload: mustJSON(map[string]any{"summary": "B"})},
			21: {ID: 21, Kind: KindFinding, State: "dismissed"},
			22: {ID: 22, Kind: KindFinding, State: "candidate"},
			23: {ID: 23, Kind: KindFinding, State: "candidate"},

			// Branch 30: one evidence_ready finding + deduped confirmed facts.
			30: {ID: 30, Kind: KindIntent, State: "done", Payload: mustJSON(map[string]any{"summary": "C"})},
			31: {ID: 31, Kind: KindFinding, State: "candidate"},
			32: {ID: 32, Kind: KindFact, State: "confirmed", Payload: mustJSON(map[string]any{"summary": "fact one"})},
			33: {ID: 33, Kind: KindFact, State: "confirmed", Payload: mustJSON(map[string]any{"summary": "fact one"})},
			34: {ID: 34, Kind: KindFact, State: "confirmed", Payload: mustJSON(map[string]any{"summary": "fact two"})},
		},
		parents: map[int64][]int64{
			10: {1}, 11: {10}, 13: {10}, 12: {10},
			20: {1}, 21: {20}, 22: {20}, 23: {20},
			30: {1}, 31: {30}, 32: {30}, 33: {30}, 34: {30},
		},
		yields: map[int64][]int64{
			10: {11, 13},
			20: {21, 22, 23},
			30: {31, 32, 33, 34},
		},
		findingVState: map[int64]string{
			11: "confirmed", 13: "candidate",
			21: "candidate", 22: "suppressed", 23: "false_positive",
			31: "evidence_ready",
		},
		findingSig: map[int64]string{
			11: "sig-sqli-1", 13: "sig-sqli-1", // same finding reported twice
		},
		assetSourceNodes: []int64{30, 30}, // two assets discovered on branch 30
	}

	health := computeBranchHealth(g, 3)
	byRoot := map[int64]BranchHealth{}
	for _, bh := range health {
		byRoot[bh.RootIntentID] = bh
	}

	if b := byRoot[10]; b.ConfirmedFindings != 1 || b.CandidateFindings != 0 || b.FindingsYielded != 1 || b.QualityFindings != 12 {
		t.Fatalf("branch 10 should dedupe to 1 confirmed (value 12), got %+v", b)
	}
	if b := byRoot[20]; b.FindingsYielded != 0 || b.QualityFindings != 0 || b.ConfirmedFindings != 0 {
		t.Fatalf("branch 20 dead-end findings must earn no value, got %+v", b)
	}
	if b := byRoot[30]; b.EvidenceReadyFindings != 1 || b.DistinctFacts != 2 || b.AttackSurface != 2 || b.QualityFindings != 8 || b.BranchValue != 14 {
		t.Fatalf("branch 30 want evidence=1 facts=2 surface=2 quality=8 value=14, got %+v", b)
	}

	// All three are productive; within a status they order by branch value desc.
	if health[0].RootIntentID != 30 || health[0].BranchValue != 14 {
		t.Fatalf("expected highest-value branch 30 first, got %+v", health)
	}
}

// TestApplyBranchPruningScalesBoostByEvidenceQuality verifies the frontier boost is
// gated on quality-weighted value and scaled by the branch's top evidence tier.
func TestApplyBranchPruningScalesBoostByEvidenceQuality(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("branch quality boost", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)

	// buildBranch creates: root intent (done) -> yielded finding (verState) and an
	// open child intent at priority 5, then returns the open intent id.
	buildBranch := func(label, nodeState, verState string) int64 {
		root, err := es.AddNode(KindIntent, map[string]any{"summary": label}, 5, "done", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		fnode, err := es.AddNode(KindFinding, map[string]any{"summary": label}, 5, nodeState, "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO findings(task_id,node_id,vulnclass,severity,summary,worker,verification_state) VALUES($1,$2,'access_control','low','s','worker',$3)`, task.ID, fnode, verState); err != nil {
			t.Fatal(err)
		}
		if err := es.Link(root, RelYields, fnode); err != nil {
			t.Fatal(err)
		}
		open, err := es.AddNode(KindIntent, map[string]any{"summary": label + " open"}, 5, "open", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if err := es.Link(root, RelSpawns, open); err != nil {
			t.Fatal(err)
		}
		return open
	}

	confirmedOpen := buildBranch("confirmed branch", "confirmed", "confirmed")
	candidateOpen := buildBranch("candidate branch", "candidate", "candidate")

	if _, err := es.ApplyBranchPruning(3); err != nil {
		t.Fatal(err)
	}

	cn, err := es.GetNode(confirmedOpen)
	if err != nil {
		t.Fatal(err)
	}
	cd, err := es.GetNode(candidateOpen)
	if err != nil {
		t.Fatal(err)
	}
	// Confirmed branch earns a deeper boost (+4 => 9) than a candidate-only one (+2 => 7).
	if cn.Priority != 9 {
		t.Fatalf("confirmed branch open intent priority = %d, want 9 (boost +4)", cn.Priority)
	}
	if cd.Priority != 7 {
		t.Fatalf("candidate branch open intent priority = %d, want 7 (boost +2)", cd.Priority)
	}

	// Later confirmation tops the already-boosted intent up to the confirmed tier,
	// exactly once.
	if _, err := d.Exec(`UPDATE findings f SET verification_state='confirmed' FROM exploration_nodes n
WHERE n.id=f.node_id AND f.task_id=$1 AND n.payload->>'summary'='candidate branch'`, task.ID); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		if _, err := es.ApplyBranchPruning(3); err != nil {
			t.Fatal(err)
		}
	}
	if cd, err = es.GetNode(candidateOpen); err != nil || cd.Priority != 9 {
		t.Fatalf("upgraded branch open intent = %+v (err %v), want priority 9 after top-up", cd, err)
	}
	if cn, err = es.GetNode(confirmedOpen); err != nil || cn.Priority != 9 {
		t.Fatalf("confirmed branch open intent = %+v (err %v), want unchanged priority 9", cn, err)
	}
}

// TestBranchDedupKeepsSameSignatureOnDifferentHosts verifies the P0-3 signature
// dedup folds re-reports on one host but keeps the same issue on two hosts apart.
func TestBranchDedupKeepsSameSignatureOnDifferentHosts(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) - skipping", err)
	}
	defer d.Close()

	task, err := d.CreateTask("branch host dedup", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	es := d.Exploration(task.ExplorationID)

	root, err := es.AddNode(KindIntent, map[string]any{"summary": "idor"}, 5, "done", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"https://a.example.test/api/users/{id}", "https://a.example.test/api/users/{id}", "", "https://b.example.test/api/users/{id}"} {
		fnode, err := es.AddNode(KindFinding, map[string]any{"summary": "idor"}, 5, "confirmed", "worker", nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO findings(task_id,node_id,vulnclass,severity,summary,worker,verification_state,correlation_signature_key,signature_endpoint) VALUES($1,$2,'access_control','low','s','worker','confirmed','same-key',NULLIF($3,''))`, task.ID, fnode, endpoint); err != nil {
			t.Fatal(err)
		}
		if err := es.Link(root, RelYields, fnode); err != nil {
			t.Fatal(err)
		}
	}
	health, err := es.EvaluateBranchHealth(3)
	if err != nil {
		t.Fatal(err)
	}
	if len(health) != 1 || health[0].ConfirmedFindings != 2 {
		t.Fatalf("want 2 confirmed findings (2 hosts, re-report and path-only report folded), got %+v", health)
	}
}
