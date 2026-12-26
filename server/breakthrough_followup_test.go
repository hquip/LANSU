package server

import (
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
)

func TestBreakthroughFollowupHelpersAndDedup(t *testing.T) {
	if got := extractBreakthroughHost("发现 https://API.Target.Example:8443/v2/admin 鉴权绕过"); got != "api.target.example" {
		t.Fatalf("got host %q, want api.target.example", got)
	}

	if !isHighValueAutoFollowupLoot(&db.LootItem{LootType: "jwt_secret", Status: "verified"}) {
		t.Fatal("expected jwt_secret loot to be eligible")
	}
	if !isHighValueAutoFollowupLoot(&db.LootItem{LootType: "ssrf_entry", Status: "unverified"}) {
		t.Fatal("expected ssrf_entry loot to be eligible")
	}
	if isHighValueAutoFollowupLoot(&db.LootItem{LootType: "session_token", Status: "verified"}) {
		t.Fatal("routine session_token must not trigger auto-followup")
	}
	if isHighValueAutoFollowupLoot(&db.LootItem{LootType: "access_key", Status: "invalid"}) {
		t.Fatal("invalid loot must not trigger auto-followup")
	}
	if isHighValueAutoFollowupLoot(&db.LootItem{LootType: "jwt_secret", Status: "unverified", Label: "自动提取签名密钥"}) {
		t.Fatal("unverified regex auto-extracted loot must not trigger auto-followup")
	}
	if !isHighValueAutoFollowupLoot(&db.LootItem{LootType: "jwt_secret", Status: "verified", Label: "自动提取签名密钥"}) {
		t.Fatal("verified auto-extracted loot should remain eligible for auto-followup")
	}

	f := &db.DBFinding{ID: 40, Severity: "high", VulnClass: "IDOR", Name: "跨租户越权", Summary: "https://gw.demo.example/api/report 返回他方数据"}
	wk, payload := buildFindingFollowupSpec(f, "gw.demo.example")
	if wk != "auto-followup:finding:gw.demo.example" {
		t.Fatalf("unexpected work_key: %q", wk)
	}
	if sum, _ := payload["summary"].(string); !strings.Contains(sum, "finding #40") || !strings.Contains(sum, "gw.demo.example") {
		t.Fatalf("unexpected follow-up summary: %q", sum)
	}

	rawExisting, _ := json.Marshal(map[string]any{"work_key": wk, "summary": "done follow-up"})
	rawOpenSameHost, _ := json.Marshal(map[string]any{"summary": "正在验证 https://other.demo.example/admin"})
	intents := []*db.Node{
		{ID: 1, Kind: db.KindIntent, State: "done", Payload: rawExisting},
		{ID: 2, Kind: db.KindIntent, State: "running", Payload: rawOpenSameHost},
	}
	if !hasExistingFollowupOrActiveOnHost(intents, wk, "gw.demo.example") {
		t.Fatal("expected duplicate work_key detected")
	}
	if !hasExistingFollowupOrActiveOnHost(intents, "auto-followup:finding:other.demo.example", "other.demo.example") {
		t.Fatal("expected active intent on same host detected")
	}
	if hasExistingFollowupOrActiveOnHost(intents, "auto-followup:finding:fresh.demo.example", "fresh.demo.example") {
		t.Fatal("expected fresh host not blocked")
	}
}
