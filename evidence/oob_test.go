package evidence

import (
	"context"
	"testing"
	"time"
)

func TestRecordSyntheticBindsCallbackEvidence(t *testing.T) {
	s, in, _ := evidenceFixture(t)
	ctx := context.Background()

	intent, err := s.DB.Exploration(in.ExplorationID).AddIntent(map[string]any{"summary": "blind ssrf"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}
	in.IntentID = intent
	in.VulnClass = "blind_ssrf"
	in.Severity = "high"
	in.Name = "blind_ssrf OOB"
	in.Summary = "received native OAST callback"
	in.Evidence = "callback details"

	req := []byte("hello-oob")
	ex := SyntheticExchange{
		SourceID: "oast:tok0123456789a:1", URL: "http://tok.oast.local/cb", Method: "GET", Status: 200,
		ReqHead: "GET /cb HTTP/1.1\r\nHost: tok.oast.local", ReqBody: req,
		RespHead: "HTTP/1.1 200 OK", RespBody: []byte("ok\n"), CapturedAt: time.Now().UnixMilli(),
	}
	out, err := s.RecordSynthetic(ctx, in, ex, "proof", "native OAST callback")
	if err != nil {
		t.Fatal(err)
	}
	if out.VerificationState != "candidate" || out.NodeID == 0 || out.FindingID == 0 {
		t.Fatalf("unexpected finding: %+v", out)
	}
	if out.Traffic == nil || len(out.Traffic.Bindings) != 1 {
		t.Fatalf("expected exactly one bound snapshot, got %+v", out.Traffic)
	}
	b := out.Traffic.Bindings[0]
	if b.Role != "proof" || b.Snapshot.Method != "GET" || b.Snapshot.ReqLen != int64(len(req)) {
		t.Fatalf("bad binding: %+v", b)
	}

	// The finding node is a candidate finding linked from the intent via yields.
	var kind, state string
	if err := s.DB.QueryRow(`SELECT kind,state FROM exploration_nodes WHERE id=$1`, out.NodeID).Scan(&kind, &state); err != nil {
		t.Fatal(err)
	}
	if kind != "finding" || state != "candidate" {
		t.Fatalf("node kind/state = %s/%s", kind, state)
	}
	var edges int
	if err := s.DB.QueryRow(`SELECT count(*) FROM exploration_edges WHERE src_id=$1 AND dst_id=$2 AND rel='yields'`, intent, out.NodeID).Scan(&edges); err != nil {
		t.Fatal(err)
	}
	if edges != 1 {
		t.Fatalf("expected one yields edge from intent, got %d", edges)
	}

	// Binding survives a fresh read.
	frozen, err := s.DB.GetFindingTraffic(ctx, out.FindingID)
	if err != nil || len(frozen.Bindings) != 1 || frozen.Bindings[0].Snapshot.ReqHash != b.Snapshot.ReqHash {
		t.Fatalf("binding did not round-trip: %+v (%v)", frozen, err)
	}
}
