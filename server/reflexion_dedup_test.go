package server

import "testing"

func TestDefenseGuardThirdPartyLookupHostFilter(t *testing.T) {
	for _, host := range []string{
		"en.wikipedia.org",
		"search.brave.com",
		"grep.app",
		"duckduckgo.com",
		"web.archive.org",
		"crt.sh",
	} {
		if !isThirdPartyLookupHost(host) {
			t.Fatalf("expected %q to be filtered as third-party lookup host", host)
		}
	}
	for _, host := range []string{
		"api.target.test",
		"www.kaggle.com",
		"console.cloud.google.com",
		"api-qa.services.mandiant.com",
	} {
		if isThirdPartyLookupHost(host) {
			t.Fatalf("expected target host %q NOT to be filtered as third-party lookup host", host)
		}
	}
}

func TestAutoReflectionDoesNotMisclassifyMissingSampleAsWAF(t *testing.T) {
	missingDetail := "约束内无法取得任何公开可引用的真实 photos.google.com/share/<shareKey>，WebFetch 连续 502/429 触发熔断，DuckDuckGo html 202"
	if !reNonWAFMissingSample.MatchString(missingDetail) {
		t.Fatalf("expected missing-sample detail to match reNonWAFMissingSample")
	}
	realWAF := "403 Forbidden by Cloudflare WAF"
	if !reWAFBlockHint.MatchString(realWAF) || reNonWAFMissingSample.MatchString(realWAF) {
		t.Fatalf("expected genuine WAF error to classify as waf_blocked")
	}
	if got := compactAutoReflectionTarget("对 Google Photos 公开分享相册（photos.google.com/share/<shareKey>）做匿名实证"); got != "photos.google.com/share" {
		t.Fatalf("compactAutoReflectionTarget = %q", got)
	}
}

func TestExoSettlementWhitelistIncludesCoordinationAndTriageTools(t *testing.T) {
	for _, name := range []string{
		"record_reflection",
		"update_intelligence",
		"update_loot",
		"notify_operator",
		"world_model_summary",
		"auth_list_identities",
		"request_task_analysis",
		"research_dispatch_pending",
	} {
		if !isExoSettlementOrLocalTool(name) {
			t.Fatalf("expected %q to be whitelisted in isExoSettlementOrLocalTool", name)
		}
	}
}
