package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"lansu/db"
)

func TestExtractStructuredArtifactsFiltersInconclusiveAndMalformedRoutes(t *testing.T) {
	// 1. Inconclusive / partial / missing sourcemap facts must not create pending leads.
	sinks, leads := ExtractStructuredArtifactsFromFact(
		1755,
		"Kaggle 组织面匿名越权仍未可判定（inconclusive）：候选路径全部未注册",
		"材料 OrganizationProfile.js 72080B（Source Map 缺失故分析状态 partial），接口 /api/v1/datasets/{view,download} 与 /api/i/ 未注册。",
		"POST /api/i/organizations.OrganizationsV2Service/GetOrganizationMembers -> 404",
		"observed",
		[]int64{1375},
	)
	if len(leads) != 0 {
		t.Fatalf("expected 0 auto leads for inconclusive/missing sourcemap fact, got %+v", leads)
	}
	for _, s := range sinks {
		if strings.Contains(s.RoutePath, "{") || s.RoutePath == "/api/i/" || s.RoutePath == "/api/i" {
			t.Fatalf("unexpected malformed/bare sink route: %+v", s)
		}
	}

	// 2. Detail mentioning "Source Map 缺失" when summary doesn't mention sourcemap must not trigger lead.
	_, leads2 := ExtractStructuredArtifactsFromFact(
		1756,
		"从 Kaggle OrganizationProfile bundle 取得组织面 RPC 列表",
		"Source Map 缺失故分析状态 partial；内网字段未见。",
		"js_analyst#30 读全 72080B",
		"observed",
		[]int64{1375},
	)
	if len(leads2) != 0 {
		t.Fatalf("expected 0 auto leads when high-signal keyword only appears in detail, got %+v", leads2)
	}

	// 3. Login route prose mentioning "next" must not falsely derive open_redirect without query/param syntax.
	sinks3, _ := ExtractStructuredArtifactsFromFact(
		1648,
		"accounts.google.com/v3/signin/identifier 返回正常登录页，next step check other hosts",
		"匿名访问 200 OK",
		"GET https://accounts.google.com/v3/signin/identifier -> 200",
		"observed",
		[]int64{1100},
	)
	for _, s := range sinks3 {
		if s.SinkType == "open_redirect" {
			t.Fatalf("unexpected open_redirect sink from bare prose word 'next': %+v", s)
		}
	}

	// 4. Genuine high-signal summary with valid URL still derives a concise lead.
	_, leads4 := ExtractStructuredArtifactsFromFact(
		1800,
		"发现公开未鉴权 /graphql 调试接口并支持内省查询",
		"POST https://api.target.example/graphql 返回完整 __schema",
		"POST https://api.target.example/graphql -> 200 OK",
		"observed",
		[]int64{10},
	)
	if len(leads4) != 1 || !strings.HasPrefix(leads4[0].Title, "自动线索：") {
		t.Fatalf("expected 1 concise auto lead for genuine graphql summary, got %+v", leads4)
	}
}

func TestExtractLootIgnoresBatchProbeRejectedControlTokens(t *testing.T) {
	args := `{"mode":"matrix","requests":[{"id":"random-control","method":"GET","url":"https://www.googleapis.com/oauth2/v3/tokeninfo?access_token=zz9Qcontrol1rand0mNoSuchToken"},{"id":"header-ctrl","method":"GET","url":"https://www.googleapis.com/oauth2/v3/tokeninfo","headers":{"Authorization":"Bearer zz9Qcontrol9rand0mNoSuchTokenXy"}}]}`
	output := `{"all_results":[{"id":"random-control","method":"GET","url":"https://www.googleapis.com/oauth2/v3/tokeninfo?access_token=zz9Qcontrol1rand0mNoSuchToken","status":400,"excerpt":"{\"error_description\":\"Invalid Value\"}"},{"id":"header-ctrl","method":"GET","url":"https://www.googleapis.com/oauth2/v3/tokeninfo","status":400,"excerpt":"{\"error_description\":\"Invalid Value\"}"}]}`
	got := ExtractLootFromLoginResponse("batch_probe", args, output, []int64{1169})
	if len(got) != 0 {
		t.Fatalf("expected 0 loot items from rejected 400 batch_probe control tokens, got %+v", got)
	}

	// Even with a random-looking non-placeholder token on a 400 Invalid Value response,
	// rejected HTTP output must suppress extraction from echoed URLs.
	output2 := `{"all_results":[{"url":"https://www.googleapis.com/oauth2/v3/tokeninfo?access_token=ya29_AbCdEfGhIjKlMnOpQrStUvWxYz","status":400,"excerpt":"Invalid Value"}]}`
	got2 := ExtractLootFromLoginResponse("batch_probe", "", output2, nil)
	if len(got2) != 0 {
		t.Fatalf("expected 0 loot items from 400 Invalid Value echoed URL, got %+v", got2)
	}
}

func TestWorldModelGapSkipsReflectedAndTestedFactRoutes(t *testing.T) {
	payload, _ := json.Marshal(map[string]any{
		"summary":  "匿名实测 https://www.kaggle.com/api/i/users.UsersService/GetUser 字段边界成立",
		"evidence": "POST https://www.kaggle.com/api/i/users.UsersService/GetUser -> 200",
	})
	facts := []*db.Node{{ID: 1646, Kind: db.KindFact, State: "confirmed", Payload: payload}}
	refs := []db.Reflection{{
		ID:           381,
		Active:       true,
		Category:     "dead_end",
		Target:       "https://www.kaggle.com/api/i/users.UsersService/GetUser",
		FailedAction: "anon GetUser",
		RootCause:    "public projection only",
	}}
	wm := BuildWorldModelMatrixFromData(facts, nil, nil, refs, "", 32)
	if len(wm.Entities) == 0 {
		t.Fatal("expected world model entity")
	}
	e := wm.Entities[0]
	if len(e.ActiveReflections) == 0 || e.FactsCount == 0 {
		t.Fatalf("expected active reflection and fact count on entity: %+v", e)
	}
}

func TestCoreAlwaysVisibleIncludesHighFreqCoordinationTools(t *testing.T) {
	for _, name := range []string{
		"capture_status",
		"research_list_pending",
		"research_dispatch_pending",
		"get_worker_trace",
		"update_intelligence",
		"update_loot",
	} {
		if !IsCoreAlwaysVisibleTool(name) {
			t.Fatalf("expected %q to be CoreAlwaysVisibleTool", name)
		}
	}
}
