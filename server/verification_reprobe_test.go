package server

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"lansu/db"
	"lansu/intercept"
	"xbai/scope"
)

func TestVerificationConcurrencyClamp(t *testing.T) {
	for in, want := range map[int]int{-1: 1, 0: 1, 1: 1, 3: 3, 8: 8, 9: 8, 100: 8} {
		if got := clampVerificationConcurrency(in); got != want {
			t.Fatalf("clamp(%d)=%d want %d", in, got, want)
		}
	}
}

func TestSelectVerificationCandidatesCapAndSameHostSerial(t *testing.T) {
	cands := []verificationCandidate{
		{FindingID: 1, HostKey: "host:a.test"},
		{FindingID: 2, HostKey: "host:a.test"},
		{FindingID: 3, HostKey: "host:b.test"},
		{FindingID: 4, HostKey: "task:7"},
		{FindingID: 5, HostKey: "host:c.test"},
		{FindingID: 6, HostKey: "host:d.test"},
	}
	got := selectVerificationCandidates(cands, map[string]int{"host:b.test": 1}, 3, 1, func(k string) bool { return k == "host:c.test" }, nil)
	if ids := candidateIDs(got); len(ids) != 3 || ids[0] != 1 || ids[1] != 4 || ids[2] != 6 {
		t.Fatalf("want [1 4 6] (same host serial, busy+cooling skipped, cap 3), got %v", ids)
	}
	if got := selectVerificationCandidates(cands, nil, 0, 2, nil, nil); len(got) != 0 {
		t.Fatalf("zero slots must pick nothing, got %v", got)
	}
}

func TestSelectVerificationCandidatesBoundedSameHostConcurrency(t *testing.T) {
	cands := []verificationCandidate{
		{FindingID: 41, HostKey: "host:lab.test"},
		{FindingID: 43, HostKey: "host:lab.test"},
		{FindingID: 44, HostKey: "host:lab.test"},
		{FindingID: 45, HostKey: "host:lab.test"},
		{FindingID: 46, HostKey: "host:lab.test"},
	}
	if ids := candidateIDs(selectVerificationCandidates(cands, nil, 3, 2, nil, nil)); len(ids) != 2 || ids[0] != 41 || ids[1] != 43 {
		t.Fatalf("same host must run up to 2 at once, got %v", ids)
	}
	// One review (e.g. a stalled #41) already active leaves exactly one same-host slot.
	if ids := candidateIDs(selectVerificationCandidates(cands[1:], map[string]int{"host:lab.test": 1}, 3, 2, nil, nil)); len(ids) != 1 || ids[0] != 43 {
		t.Fatalf("one active review must leave one same-host slot, got %v", ids)
	}
	if ids := candidateIDs(selectVerificationCandidates(cands, map[string]int{"host:lab.test": 2}, 3, 2, nil, nil)); len(ids) != 0 {
		t.Fatalf("host at its bound must pick nothing, got %v", ids)
	}
	if ids := candidateIDs(selectVerificationCandidates(cands, nil, 3, 0, nil, nil)); len(ids) != 1 {
		t.Fatalf("non-positive per-host bound must behave as 1, got %v", ids)
	}
}

func candidateIDs(got []verificationCandidate) []int64 {
	ids := []int64{}
	for _, c := range got {
		ids = append(ids, c.FindingID)
	}
	return ids
}

func TestFindingHostDerivation(t *testing.T) {
	if h := firstURLHost("目标 POST https://App.Example.test:8443/api/order/detail?id=1，参数 id"); h != "app.example.test" {
		t.Fatalf("got %q", h)
	}
	if h := firstURLHost("no url here", ""); h != "" {
		t.Fatalf("got %q", h)
	}
	task := int64(7)
	if k := verificationHostKey("", &task, 9); k != "task:7" {
		t.Fatalf("got %q", k)
	}
	if k := verificationHostKey("", nil, 9); k != "finding:9" {
		t.Fatalf("got %q", k)
	}
	if k := verificationHostKey("a.test", &task, 9); k != "host:a.test" {
		t.Fatalf("got %q", k)
	}
}

func TestValidateFindingReprobeScope(t *testing.T) {
	base := func() findingReprobeRequest {
		return findingReprobeRequest{Gap: "readback", Reason: "仅缺独立读回", BaselineProfileID: "p-a"}
	}
	host := "app.example.test"
	ok := base()
	ok.URLs = []string{"https://app.example.test/api/order/10042"}
	ok.PostRequests = []AuthDiffPostCandidate{{URL: "https://app.example.test/api/order/detail", Body: map[string]any{"orderId": 10042}}}
	if err := validateFindingReprobe(ok, host, nil, nil); err != nil {
		t.Fatalf("expected read-only in-scope probe allowed: %v", err)
	}
	cases := map[string]func(r *findingReprobeRequest){
		"bad gap":      func(r *findingReprobeRequest) { r.Gap = "explore"; r.URLs = ok.URLs },
		"no reason":    func(r *findingReprobeRequest) { r.Reason = " "; r.URLs = ok.URLs },
		"no endpoints": func(r *findingReprobeRequest) {},
		"too many":     func(r *findingReprobeRequest) { r.URLs = []string{ok.URLs[0], ok.URLs[0] + "1", ok.URLs[0] + "2"} },
		"unsafe get":   func(r *findingReprobeRequest) { r.URLs = []string{"https://app.example.test/api/order/10042/cancel"} },
		"payment get":  func(r *findingReprobeRequest) { r.URLs = []string{"https://app.example.test/api/pay?id=1"} },
		"write post": func(r *findingReprobeRequest) {
			r.PostRequests = []AuthDiffPostCandidate{{URL: "https://app.example.test/api/order/updateDetail", Body: map[string]any{"price": 1}}}
		},
		"redeem post": func(r *findingReprobeRequest) {
			r.PostRequests = []AuthDiffPostCandidate{{URL: "https://app.example.test/api/coupon/redeem", Body: map[string]any{"id": 1}}}
		},
		"secret field": func(r *findingReprobeRequest) {
			r.PostRequests = []AuthDiffPostCandidate{{URL: "https://app.example.test/api/user/info", Body: map[string]any{"password": "x"}}}
		},
		"signature": func(r *findingReprobeRequest) { r.URLs = []string{"https://app.example.test/api/order/1?sign=abc"} },
		"mutation": func(r *findingReprobeRequest) {
			r.PostRequests = []AuthDiffPostCandidate{{URL: "https://app.example.test/graphql", Body: map[string]any{"query": "mutation { del(id:1) }"}}}
		},
		"host mismatch": func(r *findingReprobeRequest) { r.URLs = []string{"https://other.example.test/api/order/10042"} },
	}
	for name, mutate := range cases {
		r := base()
		mutate(&r)
		if err := validateFindingReprobe(r, host, nil, nil); err == nil {
			t.Fatalf("%s: expected rejection", name)
		}
	}
	if err := validateFindingReprobe(ok, "", nil, nil); err == nil {
		t.Fatal("unknown finding host must reject")
	}
	block := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: host}}
	if err := validateFindingReprobe(ok, host, block, nil); err == nil || !strings.Contains(err.Error(), "资产") {
		t.Fatalf("asset gate block must reject, got %v", err)
	}
	allowOther := []db.AssetInterceptRule{{Enabled: true, Kind: "exact_domain", Pattern: "only.example.test", Action: "allow"}}
	if err := validateFindingReprobe(ok, host, nil, allowOther); err == nil {
		t.Fatal("task allowlist excluding host must reject")
	}
}

func TestFindingReprobeSingleUseAndReviewOnly(t *testing.T) {
	if os.Getenv("LANSU_PG_DSN") == "" {
		t.Skip("isolated PostgreSQL required")
	}
	s, record, _ := trafficEvidenceServer(t)
	ctx := context.Background()
	finding, _ := s.m.pg.GetFinding(record.FindingID)
	task, _ := s.m.pg.GetTask(*finding.TaskID)
	base := verificationExecution(t, s, task.ExplorationID, "reprobe-base", "Bash", "control")
	proof := verificationExecution(t, s, task.ExplorationID, "reprobe-proof", "Bash", "proof")
	if err := s.submitFindingValidation(ctx, finding.ID, verificationInput(base, proof)); err != nil {
		t.Fatal(err)
	}
	tool := s.findingReprobeTool()
	args, _ := json.Marshal(map[string]any{"gap": "readback", "reason": "x", "baseline_profile_id": "p", "urls": []string{"https://app.example.test/api/a"}})
	if _, err := tool.Call(ctx, string(args), scope.Scope{}); err == nil {
		t.Fatal("reprobe outside a running review must be rejected")
	}
	_, conversation, created, err := s.m.pg.CreateFindingRetest(ctx, finding.ID, "reprobe fixture")
	if err != nil || !created {
		t.Fatal(err)
	}
	current, _ := s.m.pg.FindingVerification(ctx, finding.ID)
	s.m.pg.Exec("UPDATE finding_review_queue SET state='running',conversation_id=$2 WHERE finding_id=$1", finding.ID, conversation.ID)
	if ok, err := s.claimFindingReprobe(ctx, finding.ID, current.Version, conversation.ID); err != nil || !ok {
		t.Fatalf("first claim: %v %v", ok, err)
	}
	if ok, _ := s.claimFindingReprobe(ctx, finding.ID, current.Version, conversation.ID); ok {
		t.Fatal("second supplemental probe in the same review must be refused")
	}
	reviewCtx := intercept.WithConvID(ctx, conversation.ID)
	if _, _, err := s.reviewContext(reviewCtx); err != nil {
		t.Fatalf("review context: %v", err)
	}
	if ok, _ := s.claimFindingReprobe(ctx, finding.ID, current.Version, conversation.ID+1); ok {
		t.Fatal("other conversation must not claim")
	}
}

func TestMarkIncompleteReprobeControls(t *testing.T) {
	report := &AuthDiffRunReport{Results: []AuthDiffEndpointResult{
		{Verdict: "properly_blocked", Compares: []AuthDiffCell{{Error: "timeout"}}},
		{Verdict: "properly_blocked", Anonymous: &AuthDiffCell{Error: "reset"}},
		{Verdict: "properly_blocked", Compares: []AuthDiffCell{{Status: 403}}},
		{Verdict: "idor_suspected", Compares: []AuthDiffCell{{Error: "x"}}},
	}}
	markIncompleteReprobeControls(report)
	got := []string{}
	for _, r := range report.Results {
		got = append(got, r.Verdict)
	}
	want := []string{"control_incomplete", "control_incomplete", "properly_blocked", "idor_suspected"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v got %v", want, got)
		}
	}
}
