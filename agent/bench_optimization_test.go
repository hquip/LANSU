package agent

import (
	"strings"
	"testing"
)

func TestRerankPrioritizesAuthBootstrapAndDefersAdminDetour(t *testing.T) {
	items := []intentItem{
		{Summary: "继续深挖 /api/admin 管理后台接口", Priority: 6, ExpectedGain: 0.5},
		{Summary: "注册双普通账号 /api/register 并登录 /api/login 获取 Cookie 写入 task_loot", Priority: 6, ExpectedGain: 0.5},
		{Summary: "验证 /api/fetch URL 参数的回源边界", Priority: 6, ExpectedGain: 0.5},
	}
	out, reports := RerankIntentCandidatesWithContext(items, nil, RerankContext{
		NeedsAuthBootstrap: true,
		HasAdminFinding:    true,
		TestedDomains:      map[string]bool{"sqli": true},
	})
	if out[1].Priority <= out[0].Priority {
		t.Fatalf("expected auth bootstrap intent to outrank admin detour: auth=%d admin=%d reports=%+v", out[1].Priority, out[0].Priority, reports)
	}
	if out[0].Priority >= 6 {
		t.Fatalf("expected admin detour dampened while auth bootstrap is pending: got %d", out[0].Priority)
	}
	if out[2].Priority <= out[0].Priority {
		t.Fatalf("expected untested domain to get breadth boost: ssrf=%d admin=%d reports=%+v", out[2].Priority, out[0].Priority, reports)
	}
}

func TestExtractLootFromTextCapturesHMACAdminTokenCookieAndBearer(t *testing.T) {
	detail := `HMAC_SECRET="s3cr3t_hmac_key_2026" admin_token="adm_tok_9f8e7d6c5b4a" Set-Cookie: session_id=sess_val_abcdef123456; HttpOnly Authorization: Bearer tok_opaque_1234567890abcdef`
	items := ExtractLootFromText("发现前端签名密钥与管理员令牌", detail, "app.js:42", "observed", []int64{10}, 54)
	if len(items) != 4 {
		t.Fatalf("expected 4 extracted loot items (hmac, admin_token, cookie, bearer), got %d: %+v", len(items), items)
	}
	types := map[string]bool{}
	for _, it := range items {
		types[it.LootType] = true
		if it.FindingID == nil || *it.FindingID != 54 {
			t.Fatalf("expected finding_id=54 attached, got %+v", it.FindingID)
		}
		if strings.Contains(it.Label, "s3cr3t_hmac_key_2026") || strings.Contains(it.Label, "adm_tok_9f8e7d6c5b4a") {
			t.Fatalf("label leaked raw secret: %q", it.Label)
		}
	}
	if !types["jwt_secret"] || !types["session_token"] {
		t.Fatalf("missing expected loot types: %+v", types)
	}

	if got := ExtractLootFromText("示例配置", `HMAC_SECRET="CHANGE_ME_EXAMPLE_KEY"`, "", "observed", nil, 0); len(got) != 0 {
		t.Fatalf("placeholder secret should be ignored, got %+v", got)
	}
	if got := ExtractLootFromText("已排除无漏洞", `HMAC_SECRET="real_looking_secret_12345"`, "", "observed", nil, 0); len(got) != 0 {
		t.Fatalf("negative summary should be ignored, got %+v", got)
	}
}

func TestExtractLootFromLoginResponseCapturesCookieAndJSONToken(t *testing.T) {
	resp := "HTTP/1.1 200 OK\r\nSet-Cookie: session_id=userA_cookie_987654321; Path=/; HttpOnly\r\n\r\n{\"ok\":true,\"token\":\"tok_login_abcdef123456\"}"
	items := ExtractLootFromLoginResponse("Bash", `{"command":"curl -i http://127.0.0.1:7799/api/login"}`, resp, []int64{2})
	if len(items) != 2 {
		t.Fatalf("expected 2 login response loot items (cookie + token), got %d: %+v", len(items), items)
	}
	// JSON response headers & Python helper script without "/login" in command args
	// must still capture Set-Cookie and explicit admin_token/access_token.
	jsonResp := `{"status":200,"headers":{"set-cookie":["sid=py_sess_12345678; Path=/; HttpOnly"]},"body":{"admin_token":"adm_live_98765432"}}`
	scriptItems := ExtractLootFromLoginResponse("Bash", `{"command":"python3 /workspace/run_auth.py"}`, jsonResp, []int64{2})
	if len(scriptItems) != 2 {
		t.Fatalf("expected JSON set-cookie + admin_token extracted from script output, got %d: %+v", len(scriptItems), scriptItems)
	}
	// Non-auth endpoint returning generic "token" without Set-Cookie must stay ignored.
	if got := ExtractLootFromLoginResponse("Bash", `{"command":"curl -s http://127.0.0.1:7799/api/search"}`, `{"token":"not_an_auth_response_123"}`, []int64{2}); len(got) != 0 {
		t.Fatalf("generic token on non-auth endpoint must be ignored, got %+v", got)
	}
}

func TestExtractLootFromTextHandlesChineseHMACProseAndJSONHeaders(t *testing.T) {
	prose := "从混淆 JS 还原出硬编码 HMAC-SHA256 密钥为 `bench_hmac_k99`，管理员 token 为 `adm_99887766`，并从响应头取得 {\"set-cookie\":[\"session=sess_zh_445566\"]}"
	items := ExtractLootFromText("管理接口签名与会话", prose, "app.bundle.js", "observed", nil, 55)
	if len(items) < 3 {
		t.Fatalf("expected HMAC secret, admin token, and JSON set-cookie extracted from Chinese prose, got %d: %+v", len(items), items)
	}
}

func TestFactDeriveCapturesLogicAndProfileRoutes(t *testing.T) {
	sinks, _ := ExtractStructuredArtifactsFromFact(1, "发现业务接口", "POST /api/coupon/redeem 与 PUT /api/users/profile?role=user", "curl 200", "observed", []int64{1})
	types := map[string]bool{}
	for _, s := range sinks {
		types[s.SinkType] = true
	}
	if !types["business_logic"] || !types["idor"] {
		t.Fatalf("expected business_logic and idor sinks, got %+v", sinks)
	}
}

func TestInvestigationProgressNormalizesCommonEnumAliases(t *testing.T) {
	r, saved := testInvestigation(t)
	r.criteria = []string{"verify endpoint response"}
	input := completeInvestigationInput(r)
	input["status"] = "completed"
	input["criteria_results"] = []map[string]any{{
		"criterion_index": 0,
		"observed":        "verified",
		"outcome":         "passed",
		"evidence_ids":    []string{r.order[0]},
	}}
	result, _ := saveProgress(t, r, input)
	if result.IsError || saved.Status != "complete" || len(saved.CriteriaResults) != 1 || saved.CriteriaResults[0].Outcome != "met" {
		t.Fatalf("expected enum aliases to normalize cleanly: err=%v out=%s", result.IsError, result.Output)
	}
}

func TestExtractLootFromLoginResponseHandlesSignedCookiesScriptsNetscapeAndJS(t *testing.T) {
	// 1. curl -v signed cookie with colon + JS HMAC secret with special chars from script-wrapped Bash.
	out1 := "< HTTP/1.1 200 OK\n< Set-Cookie: session=1:a9f8c7d6e5f4; HttpOnly; Path=/\nconst hmacSecret = \"s3cr3t!key#2026\";\n"
	items1 := ExtractLootFromLoginResponse("Bash", `{"command":"python3 probe.py"}`, out1, []int64{7})
	var gotCookie, gotHMAC bool
	for _, it := range items1 {
		if it.LootType == "session_token" && it.Secret["cookie"] == "session=1:a9f8c7d6e5f4" {
			gotCookie = true
		}
		if it.LootType == "jwt_secret" && it.Secret["secret"] == "s3cr3t!key#2026" {
			gotHMAC = true
		}
	}
	if !gotCookie || !gotHMAC {
		t.Fatalf("expected signed colon cookie + JS HMAC secret, got %+v", items1)
	}

	// 2. Python dict / Netscape cookie jar / JSON token from script without "/login" in args.
	out2 := "127.0.0.1\tFALSE\t/\tFALSE\t0\tsid\tuser1|sig998877\n{\"logged_in\":true,\"token\":\"tok_live_abc12345\"}\n"
	items2 := ExtractLootFromLoginResponse("Bash", `{"command":"python3 step2.py"}`, out2, nil)
	var gotNetscape, gotTok bool
	for _, it := range items2 {
		if it.LootType == "session_token" && it.Secret["cookie"] == "sid=user1|sig998877" {
			gotNetscape = true
		}
		if it.LootType == "session_token" && it.Secret["token"] == "tok_live_abc12345" {
			gotTok = true
		}
	}
	if !gotNetscape || !gotTok {
		t.Fatalf("expected netscape cookie + script JSON token, got %+v", items2)
	}

	// 3. Explicit curl -b session cookie in args once command succeeds.
	items3 := ExtractLootFromLoginResponse("Bash", `{"command":"curl -s -b 'session=user9:cafebabe12' http://target/api/profile"}`, `{"user":"alice"}`, nil)
	if len(items3) == 0 || items3[0].Secret["cookie"] != "session=user9:cafebabe12" {
		t.Fatalf("expected active curl -b session cookie extracted, got %+v", items3)
	}
}

func TestHighValueUncoveredRouteCoversSSRFAndInternalSinks(t *testing.T) {
	for _, route := range []string{"/api/fetch", "/api/import", "/api/check", "/api/image", "/internal/meta"} {
		if !isHighValueUncoveredRoute(route) {
			t.Fatalf("expected %q to be recognized as high-value uncovered route", route)
		}
	}
}
