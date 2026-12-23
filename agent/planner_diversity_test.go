package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
)

func TestNormalizeAndExtractDiversityHosts(t *testing.T) {
	if got := normalizeDiversityHost("https://WWW.Kaggle.com:443/api/v1"); got != "www.kaggle.com" {
		t.Fatalf("got %q, want www.kaggle.com", got)
	}
	if got := normalizeDiversityHost(".google.com."); got != "google.com" {
		t.Fatalf("got %q, want google.com", got)
	}
	if got := diversityRootBucket("aistudio.google.com"); got != "google.com" {
		t.Fatalf("got root bucket %q, want google.com", got)
	}

	known := map[string]bool{
		"www.kaggle.com":            true,
		"aistudio.google.com":       true,
		"colab.research.google.com": true,
	}
	hosts := extractDiversityHosts("测试 https://www.kaggle.com/api/i/kernels 与 https://aistudio.google.com/app", known)
	if len(hosts) != 2 || hosts[0] != "www.kaggle.com" || hosts[1] != "aistudio.google.com" {
		t.Fatalf("unexpected extracted hosts: %v", hosts)
	}

	hostsPlain := extractDiversityHosts("继续排查 colab.research.google.com 笔记本接口", known)
	if len(hostsPlain) != 1 || hostsPlain[0] != "colab.research.google.com" {
		t.Fatalf("unexpected plain host match: %v", hostsPlain)
	}
}

func TestIsZeroProbeBookkeepingIntent(t *testing.T) {
	if !isZeroProbeBookkeepingIntent("【零发包·证据表裁决性核对，不重写】仅读既有流量与记录层") {
		t.Fatal("expected zero-probe bookkeeping intent to be detected")
	}
	if !isZeroProbeBookkeepingIntent("零发包把 coverage_frontier 整理成【已被前沿真正消费】的记录") {
		t.Fatal("expected zero-probe frontier cleanup intent to be detected")
	}
	if isZeroProbeBookkeepingIntent("使用 browser 打开 https://app.example.com/admin 抓取真实 XHR 并用账号 B 做差分") {
		t.Fatal("active browser/API verification intent must NOT be flagged as zero-probe")
	}
}

func TestRenderPlannerBreakthroughFollowup(t *testing.T) {
	mkFinding := func(id int64, sev, vc, name string) *db.Node {
		raw, _ := json.Marshal(map[string]any{"severity": sev, "vulnclass": vc, "name": name})
		return &db.Node{ID: id, Kind: db.KindFinding, State: "active", Payload: raw}
	}
	mkIntent := func(id int64, summary string) *db.Node {
		raw, _ := json.Marshal(map[string]any{"summary": summary})
		return &db.Node{ID: id, Kind: db.KindIntent, State: "done", Payload: raw}
	}
	findings := []*db.Node{
		mkFinding(20, "high", "auth_bypass", "https://api.alpha.example 签名校验绕过"),
		mkFinding(21, "high", "idor", "https://api.beta.example 跨租户越权"),
		mkFinding(22, "medium", "info", "https://api.gamma.example 低危信息"),
	}
	intents := []*db.Node{
		mkIntent(25, "纵深跟进 https://api.beta.example 管理员接口"),
		mkIntent(26, "二次跟进 https://api.beta.example 写操作权限"),
	}
	got := renderPlannerBreakthroughFollowup(findings, intents)
	if !strings.Contains(got, "api.alpha.example") {
		t.Fatalf("expected unfollowed high breakthrough api.alpha.example, got:\n%s", got)
	}
	if strings.Contains(got, "api.beta.example") {
		t.Fatalf("already-followed api.beta.example (>=2 post intents) should be omitted, got:\n%s", got)
	}
	if strings.Contains(got, "api.gamma.example") {
		t.Fatalf("medium finding should not appear in high/critical breakthrough list, got:\n%s", got)
	}
}
