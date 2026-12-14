package server

import (
	"strings"
	"testing"

	"lansu/db"
)

func TestSelectInjectSkills_MatchAndRank(t *testing.T) {
	// Endpoint signals sql + cloud; sql uncovered, cloud already covered.
	// sql-injection (uncovered) should rank ahead of the cloud skills.
	in := routeInputs{
		visible:       []string{"api-recon", "sql-injection", "cloud-storage-probe", "cloud-credential-audit", "ssrf-observation"},
		endpointTech:  []string{"mysql", "s3"},
		coveredSkills: []string{"cloud-storage-probe"}, // covers "cloud"
	}
	got := selectInjectSkills(in, 2)
	if len(got) != 2 {
		t.Fatalf("want 2 picks, got %v", got)
	}
	if got[0] != "sql-injection" {
		t.Fatalf("want sql-injection first (uncovered sql domain), got %v", got)
	}
	// ssrf-observation has no endpoint overlap and must not be picked.
	for _, n := range got {
		if n == "ssrf-observation" {
			t.Fatalf("ssrf-observation has no endpoint overlap, should not be selected: %v", got)
		}
	}
}

func TestSelectInjectSkills_NoSignalReturnsNil(t *testing.T) {
	in := routeInputs{visible: []string{"sql-injection", "ssrf-observation"}}
	if got := selectInjectSkills(in, 2); got != nil {
		t.Fatalf("no endpoint signal must return nil, got %v", got)
	}
}

func TestSelectInjectSkills_SkipsCoreAndCustom(t *testing.T) {
	// api-recon is core; unknown-custom has no domain. Only sql-injection is routable.
	in := routeInputs{
		visible:      []string{"api-recon", "unknown-custom", "sql-injection"},
		endpointTech: []string{"mysql"},
	}
	got := selectInjectSkills(in, 5)
	if len(got) != 1 || got[0] != "sql-injection" {
		t.Fatalf("want only [sql-injection] (core/custom excluded), got %v", got)
	}
}

func TestSelectInjectSkills_OnlyFromVisible(t *testing.T) {
	// sql-injection matches the endpoint but is NOT visible → never selected.
	in := routeInputs{
		visible:      []string{"ssrf-observation"},
		endpointTech: []string{"mysql"},
	}
	if got := selectInjectSkills(in, 3); got != nil {
		t.Fatalf("must never select outside visible set, got %v", got)
	}
}

func TestSelectInjectSkills_MaxZero(t *testing.T) {
	in := routeInputs{visible: []string{"sql-injection"}, endpointTech: []string{"mysql"}}
	if got := selectInjectSkills(in, 0); got != nil {
		t.Fatalf("max<=0 must return nil, got %v", got)
	}
}

func TestRenderLootGuidanceBlock_Format(t *testing.T) {
	cands := []*db.LootPivotCandidate{
		{LootLabel: "admin-cookie", LootType: "cookie", LootStatus: "valid", TargetAssetID: 7, TargetLabel: "admin.example.com", Rationale: "same auth domain"},
		{LootLabel: "api-key", LootType: "token", LootStatus: "valid"},
	}
	out := renderLootGuidanceBlock(cands, 15, true)
	if out == "" {
		t.Fatal("expected non-empty loot block")
	}
	for _, want := range []string{"战利品「admin-cookie」", "(cookie,valid)", "#7", "admin.example.com", "same auth domain", "dispatch_loot_pivots"} {
		if !strings.Contains(out, want) {
			t.Fatalf("loot block missing %q:\n%s", want, out)
		}
	}
	// No raw secret values should ever be rendered (candidates carry none).
	if strings.Contains(out, "secret") {
		t.Fatalf("loot block must not contain secrets:\n%s", out)
	}
}

func TestRenderLootGuidanceBlock_RespectsMax(t *testing.T) {
	cands := []*db.LootPivotCandidate{
		{LootLabel: "a", LootType: "t", LootStatus: "valid"},
		{LootLabel: "b", LootType: "t", LootStatus: "valid"},
		{LootLabel: "c", LootType: "t", LootStatus: "valid"},
	}
	out := renderLootGuidanceBlock(cands, 2, true)
	if !strings.Contains(out, "「a」") || !strings.Contains(out, "「b」") {
		t.Fatalf("want first two candidates, got:\n%s", out)
	}
	if strings.Contains(out, "「c」") {
		t.Fatalf("max=2 must cap at two candidates, got:\n%s", out)
	}
}

func TestRenderLootGuidanceBlock_Empty(t *testing.T) {
	if out := renderLootGuidanceBlock(nil, 15, true); out != "" {
		t.Fatalf("no candidates must render empty, got %q", out)
	}
	if out := renderLootGuidanceBlock([]*db.LootPivotCandidate{{LootLabel: "x"}}, 0, true); out != "" {
		t.Fatalf("max<=0 must render empty, got %q", out)
	}
}

// Worker runs have no dispatch_loot_pivots tool: their loot block must stay
// informational and never advertise that tool.
func TestRenderLootGuidanceBlock_WorkerNoDispatch(t *testing.T) {
	cands := []*db.LootPivotCandidate{
		{LootLabel: "admin-cookie", LootType: "cookie", LootStatus: "valid", TargetAssetID: 7, TargetLabel: "admin.example.com"},
	}
	out := renderLootGuidanceBlock(cands, 15, false)
	if out == "" {
		t.Fatal("expected non-empty worker loot block")
	}
	if strings.Contains(out, "dispatch_loot_pivots") {
		t.Fatalf("worker block must not advertise dispatch_loot_pivots:\n%s", out)
	}
	if !strings.Contains(out, "战利品「admin-cookie」") {
		t.Fatalf("worker block should still list the loot:\n%s", out)
	}
}

// A signed/presigned target URL must never leak its signing query into the prompt.
func TestRenderLootGuidanceBlock_StripsSignedURL(t *testing.T) {
	signed := "https://bucket.example.com/report.pdf?X-Amz-Signature=deadbeef&X-Amz-Expires=3600"
	cands := []*db.LootPivotCandidate{
		{LootLabel: "export", LootType: "url", LootStatus: "valid", TargetAssetID: 9,
			TargetLabel: signed,
			Rationale:   "可复用 " + signed + " 做访问验证"},
	}
	out := renderLootGuidanceBlock(cands, 15, true)
	if strings.Contains(out, "X-Amz-Signature") || strings.Contains(out, "deadbeef") || strings.Contains(out, "?") {
		t.Fatalf("signed URL query must be stripped from prompt:\n%s", out)
	}
	if !strings.Contains(out, "https://bucket.example.com/report.pdf") {
		t.Fatalf("host/path should be preserved:\n%s", out)
	}
}

func TestTruncateUTF8_Boundary(t *testing.T) {
	s := "汉字abc" // each 汉/字 is 3 bytes
	// cut inside the second rune; must back off to a valid boundary (first rune only).
	out := truncateUTF8(s, 4)
	if out != "汉" {
		t.Fatalf("want 汉, got %q", out)
	}
	if truncateUTF8(s, 0) != "" {
		t.Fatal("n<=0 must return empty")
	}
	if truncateUTF8("ab", 10) != "ab" {
		t.Fatal("n>=len must return input unchanged")
	}
}

func TestSelectInjectSkills_RaceConditionAndSSRFKeywords(t *testing.T) {
	visible := []string{"api-recon", "business-logic-testing", "ssrf-observation", "sql-injection"}
	cases := []struct {
		name     string
		taskText string
		want     string
	}{
		{name: "coupon_race_cn", taskText: "测试优惠券核销状态机并发竞态", want: "business-logic-testing"},
		{name: "coupon_race_en", taskText: "verify coupon race condition on checkout", want: "business-logic-testing"},
		{name: "toctou_en", taskText: "check TOCTOU on balance deduction", want: "business-logic-testing"},
		{name: "ssrf_webhook", taskText: "检查 webhook URL 拉取与代理", want: "ssrf-observation"},
		{name: "ssrf_proxy_en", taskText: "test fetch proxy endpoint", want: "ssrf-observation"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := selectInjectSkills(routeInputs{visible: visible, taskText: tc.taskText}, 1)
			if len(got) != 1 || got[0] != tc.want {
				t.Fatalf("taskText=%q: want [%s], got %v", tc.taskText, tc.want, got)
			}
		})
	}

	// Anti-false-positive: "trace" must not trigger logic via "race", and generic
	// open-redirect / browser navigation words must not trigger ssrf.
	negCases := []struct {
		name     string
		taskText string
	}{
		{name: "stack_trace_not_logic", taskText: "inspect error stack trace in response"},
		{name: "open_redirect_not_ssrf", taskText: "check open redirect after login"},
		{name: "cn_redirect_not_ssrf", taskText: "检查页面跳转与前端路由"},
	}
	for _, tc := range negCases {
		t.Run(tc.name, func(t *testing.T) {
			got := selectInjectSkills(routeInputs{visible: visible, taskText: tc.taskText}, 3)
			if len(got) != 0 {
				t.Fatalf("taskText=%q: want no match, got %v", tc.taskText, got)
			}
		})
	}
}
