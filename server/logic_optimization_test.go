package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"lansu/agent"
	"lansu/db"
	authstate "lansu/identity"
)

func TestLogicSpecialistWiringAndSafePromptUpgrade(t *testing.T) {
	s, _, _ := managedTaskFixture(t)

	// 1. Verify auth_logic_tester received research ledger, reflexion, and KB tools.
	wantAuthTools := []string{
		"research_get_overview",
		"research_get_item",
		"research_save_feature",
		"research_save_case",
		"research_save_chain",
		"record_reflection",
		"kb_search",
		"kb_get",
		"kb_mark_used",
	}
	for _, tk := range wantAuthTools {
		row, err := s.m.pg.GetTool(tk)
		if err != nil || row == nil {
			t.Fatalf("expected tool %q to exist in catalog: err=%v", tk, err)
		}
		found := false
		for _, ak := range row.Agents {
			if ak == "auth_logic_tester" {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("tool %q not bound to auth_logic_tester: agents=%v", tk, row.Agents)
		}
	}

	// 2. Verify injection_tester & client_xss_tester received reflexion & KB tools.
	for _, roleKey := range []string{"injection_tester", "client_xss_tester"} {
		for _, tk := range []string{"record_reflection", "kb_search", "kb_get", "kb_mark_used"} {
			row, err := s.m.pg.GetTool(tk)
			if err != nil || row == nil {
				t.Fatalf("expected tool %q in catalog: err=%v", tk, err)
			}
			found := false
			for _, ak := range row.Agents {
				if ak == roleKey {
					found = true
					break
				}
			}
			if !found {
				t.Fatalf("tool %q not bound to %s: agents=%v", tk, roleKey, row.Agents)
			}
		}
	}

	// 3. Verify legacy default prompt upgrades cleanly while custom prompt stays untouched.
	role, err := s.m.pg.GetAgentByKey("auth_logic_tester")
	if err != nil || role == nil {
		t.Fatalf("auth_logic_tester missing: %v", err)
	}
	cur, err := s.m.pg.CurrentPrompt(role.ID)
	if err != nil || !strings.Contains(cur, "Tier 0") || !strings.Contains(cur, "写后独立读回") {
		t.Fatalf("expected upgraded auth_logic_tester prompt with Tier 0 & read-back rules, got len=%d", len(cur))
	}

	// Simulate an existing DB with unmodified legacy prompt -> re-running migration upgrades it.
	if _, err := s.m.pg.ResetPromptToDefault(role.ID, agent.AuthLogicTesterLegacyPrompt); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetBool("logic_specialist_wiring_v1", false); err != nil {
		t.Fatal(err)
	}
	if err := s.seedLogicSpecialistWiring(); err != nil {
		t.Fatalf("seedLogicSpecialistWiring upgrade failed: %v", err)
	}
	upgraded, _ := s.m.pg.CurrentPrompt(role.ID)
	if !strings.Contains(upgraded, "Tier 0") {
		t.Fatalf("expected legacy prompt to upgrade automatically")
	}

	// Simulate custom user prompt -> migration must NOT overwrite it.
	const customPrompt = "用户自定义的认证逻辑提示词，严禁覆盖"
	if _, err := s.m.pg.SavePrompt(role.ID, customPrompt, "custom edit", "operator"); err != nil {
		t.Fatal(err)
	}
	if err := s.m.pg.SetBool("logic_specialist_wiring_v1", false); err != nil {
		t.Fatal(err)
	}
	if err := s.seedLogicSpecialistWiring(); err != nil {
		t.Fatalf("seedLogicSpecialistWiring custom preserve failed: %v", err)
	}
	afterCustom, _ := s.m.pg.CurrentPrompt(role.ID)
	if afterCustom != customPrompt {
		t.Fatalf("custom user prompt was overwritten: got %q", afterCustom)
	}
}

func TestAuthDiffReadonlyPostJSONAndGuardrails(t *testing.T) {
	var unsafeHits atomic.Int32
	targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/api/me":
			switch auth {
			case "Bearer tok_post_a":
				_, _ = w.Write([]byte(`{"user":{"id":"user_a","role":"user"}}`))
			case "Bearer tok_post_b":
				_, _ = w.Write([]byte(`{"user":{"id":"user_b","role":"user"}}`))
			default:
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			}
		case "/api/order/detail":
			if r.Method != http.MethodPost {
				w.WriteHeader(405)
				return
			}
			if auth == "" {
				w.WriteHeader(401)
				_, _ = w.Write([]byte(`{"code":401,"msg":"未登录"}`))
				return
			}
			var body map[string]any
			_ = json.NewDecoder(r.Body).Decode(&body)
			// Bug: returns user_a's order to user_b as well.
			_, _ = w.Write([]byte(fmt.Sprintf(`{"code":0,"data":{"order_id":%v,"owner":"user_a","email":"alice@example.test","phone":"13800001111","amount":19900}}`, body["orderId"])))
		case "/api/order/queryList":
			if r.Method != http.MethodPost {
				w.WriteHeader(405)
				return
			}
			switch auth {
			case "Bearer tok_post_a":
				_, _ = w.Write([]byte(`{"code":0,"items":[{"order_id":10042,"owner":"user_a","amount":19900}]}`))
			case "Bearer tok_post_b":
				// Properly denied via HTTP 200 soft-error JSON envelope!
				_, _ = w.Write([]byte(`{"code":40300,"success":false,"msg":"无权访问该租户数据"}`))
			default:
				_, _ = w.Write([]byte(`{"code":40100,"success":false,"msg":"请先登录"}`))
			}
		case "/api/order/updateDetail", "/api/order/customAction", "/api/user/info":
			unsafeHits.Add(1)
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"mutated":true}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer targetSrv.Close()

	srv, _, _ := managedTaskFixture(t)
	srv.identityHTTPClient = targetSrv.Client()
	srv.jwtKey = []byte("test-auth-diff-post-jwt-secret-32")

	task, err := srv.m.CreateTaskWithOptions("POST Diff Target", "Detect POST JSON IDOR safely", db.TaskCreateOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var taskID int64
	fmt.Sscanf(task.ID, "%d", &taskID)
	store := srv.identityStore()
	ctx := context.Background()

	profA, err := store.Import(ctx, taskID, authstate.Import{
		Label: "账号A", Origin: targetSrv.URL,
		Probe:       authstate.Probe{URL: targetSrv.URL + "/api/me", SubjectPath: "user.id", ExpectedSubject: "user_a", RolePath: "user.role", ExpectedRole: "user"},
		Credentials: authstate.Credentials{Headers: map[string]string{"Authorization": "Bearer tok_post_a"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	profA, err = store.Verify(ctx, taskID, profA.ID)
	if err != nil || profA.State != "verified" {
		t.Fatalf("verify A: %v %s", err, profA.State)
	}
	profB, err := store.Import(ctx, taskID, authstate.Import{
		Label: "账号B", Origin: targetSrv.URL,
		Probe:       authstate.Probe{URL: targetSrv.URL + "/api/me", SubjectPath: "user.id", ExpectedSubject: "user_b", RolePath: "user.role", ExpectedRole: "user"},
		Credentials: authstate.Credentials{Headers: map[string]string{"Authorization": "Bearer tok_post_b"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	profB, err = store.Verify(ctx, taskID, profB.ID)
	if err != nil || profB.State != "verified" {
		t.Fatalf("verify B: %v %s", err, profB.State)
	}

	tok, err := signJWT(srv.jwtKey)
	if err != nil {
		t.Fatal(err)
	}
	reqBody, _ := json.Marshal(map[string]any{
		"baseline_profile_id": profA.ID,
		"compare_profile_ids": []string{profB.ID},
		"include_anonymous":   true,
		"write_facts":         true,
		"post_requests": []map[string]any{
			{"url": targetSrv.URL + "/api/order/detail", "body": map[string]any{"orderId": 10042}},
			{"url": targetSrv.URL + "/api/order/queryList", "body": map[string]any{"tenantId": 99}},
			{"url": targetSrv.URL + "/api/order/updateDetail", "body": map[string]any{"orderId": 10042, "price": 1}},
			{"url": targetSrv.URL + "/api/order/customAction", "body": map[string]any{"orderId": 10042}},
			{"url": targetSrv.URL + "/api/order/detail", "body": map[string]any{"orderId": 10042, "sign": "deadbeef"}},
			{"url": targetSrv.URL + "/api/user/info", "body": map[string]any{"password": "never-replay"}},
		},
	})
	httpReq := httptest.NewRequest("POST", fmt.Sprintf("/api/tasks/%s/auth/diff", task.ID), bytes.NewReader(reqBody))
	httpReq.Header.Set("Authorization", "Bearer "+tok)
	httpReq.Header.Set("Content-Type", "application/json")
	rr := httptest.NewRecorder()
	srv.Handler().ServeHTTP(rr, httpReq)
	if rr.Code != 200 {
		t.Fatalf("POST auth/diff status=%d body=%s", rr.Code, rr.Body.String())
	}
	if unsafeHits.Load() != 0 {
		t.Fatalf("safety violation: %d unsafe/non-allowlisted POST endpoints were actually hit!", unsafeHits.Load())
	}

	var report AuthDiffRunReport
	if err := json.Unmarshal(rr.Body.Bytes(), &report); err != nil {
		t.Fatal(err)
	}
	if report.AnomaliesCount != 1 {
		t.Fatalf("expected exactly 1 POST IDOR anomaly, got %d: %+v", report.AnomaliesCount, report.Results)
	}
	if report.SignatureSkipped != 1 {
		t.Fatalf("expected 1 signed POST body skipped, got %d", report.SignatureSkipped)
	}
	if len(report.FactsWritten) != 1 {
		t.Fatalf("expected 1 inferred fact written, got %v", report.FactsWritten)
	}

	verdicts := map[string]AuthDiffEndpointResult{}
	for _, r := range report.Results {
		key := r.URL + "|" + r.BodyExcerpt
		verdicts[key] = r
	}
	detailRes := verdicts[targetSrv.URL+`/api/order/detail|{"orderId":10042}`]
	if detailRes.Method != "POST" || detailRes.Verdict != "idor_suspected" || !detailRes.HasObjectID {
		t.Fatalf("expected POST /api/order/detail -> idor_suspected with HasObjectID=true, got %+v", detailRes)
	}
	queryRes := verdicts[targetSrv.URL+`/api/order/queryList|{"tenantId":99}`]
	if queryRes.Verdict != "properly_blocked" {
		t.Fatalf("expected HTTP 200 soft-error denial to be properly_blocked, got %+v", queryRes)
	}
}

func TestAuthDiffSynthesizeCrossAccountPostObjectCandidates(t *testing.T) {
	base := []AuthDiffCandidate{
		{
			Method:      http.MethodPost,
			URL:         "https://app.example.test/api/order/detail",
			URLTemplate: "/api/order/detail",
			Body:        `{"orderId":20001,"includeItems":true}`,
			ContentType: "application/json",
			TrafficID:   "tr-1",
			HasObjectID: true,
		},
	}
	objects := []APIObjectOwnership{
		{Field: "order_id", Value: "10042", Origin: "https://app.example.test"},
		{Field: "order_id", Value: "20001", Origin: "https://app.example.test"},
	}
	seen := map[string]bool{
		"POST https://app.example.test/api/order/detail\n" + base[0].Body: true,
	}
	synth := synthesizePostObjectCandidates(base, objects, seen, 5)
	if len(synth) != 1 {
		t.Fatalf("expected 1 synthesized cross-account POST candidate, got %d: %+v", len(synth), synth)
	}
	if synth[0].Method != http.MethodPost || !strings.Contains(synth[0].Body, `"orderId":10042`) {
		t.Fatalf("unexpected synthesized body: %+v", synth[0])
	}
	if !strings.HasPrefix(synth[0].SynthesizedFrom, "cross_account_object_id:order_id=10042") {
		t.Fatalf("unexpected SynthesizedFrom tag: %q", synth[0].SynthesizedFrom)
	}
}

func TestFindingGraderBusinessLogicAntiFPDetectorsAndLegacyUpgrade(t *testing.T) {
	spec := defaultBuiltinFindingGrader()

	// 1. HTTP 200 soft-error denial must be hard-blocked.
	sc1, v1, hb1, dbs1, _ := evaluateItemWithGrader(spec, graderEvalInput{
		Category:        "access_control",
		VulnClass:       "水平越权",
		Severity:        "high",
		Mode:            "live",
		Summary:         "账号B访问订单接口返回 HTTP 200",
		BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"code\":0,\"order_id\":10042,\"amount\":19900}",
		ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"code\":40300,\"success\":false,\"msg\":\"无权限操作该订单，状态不允许变更\"}",
		Checks:          map[string]bool{"distinct_identities": true},
	})
	if !hb1 || v1 != "high_fp_risk" {
		t.Fatalf("expected HTTP 200 soft-error denial to be hard_blocked/high_fp_risk, got score=%.3f verdict=%s hb=%v dbs=%+v", sc1, v1, hb1, dbs1)
	}

	// 2. Business logic write-only 200 OK without independent read-back must be hard-blocked.
	sc2, v2, hb2, dbs2, _ := evaluateItemWithGrader(spec, graderEvalInput{
		Category:        "business_logic",
		VulnClass:       "业务逻辑金额篡改",
		Severity:        "high",
		Mode:            "live",
		Summary:         "提交 price=1 返回 HTTP 200 OK",
		Observed:        "POST /api/checkout 返回 code=0 msg=ok",
		BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"code\":0,\"msg\":\"ok\",\"order_id\":1001}",
		ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"code\":0,\"msg\":\"ok\",\"order_id\":1002}",
	})
	if !hb2 || v2 != "high_fp_risk" {
		t.Fatalf("expected business_logic missing readback to be hard_blocked/high_fp_risk, got score=%.3f verdict=%s hb=%v dbs=%+v", sc2, v2, hb2, dbs2)
	}

	// 3. Business logic with independent read-back confirming persisted paid_amount=1 must PASS.
	sc3, v3, hb3, dbs3, _ := evaluateItemWithGrader(spec, graderEvalInput{
		Category:        "business_logic",
		VulnClass:       "业务逻辑金额篡改",
		Severity:        "critical",
		Mode:            "live",
		Summary:         "独立读回证实落库实付金额为 1 分",
		Observed:        "独立 GET /api/orders/9901 读回 paid_amount=1，对照组为 19900",
		BaselineSnippet: "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"order_id\":9900,\"unit_price\":19900,\"paid_amount\":19900,\"status\":\"paid\"}",
		ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"order_id\":9901,\"unit_price\":1,\"paid_amount\":1,\"status\":\"paid\",\"readback_verified\":true}",
		Checks:          map[string]bool{"readback_verified": true, "persisted_effect": true},
	})
	if hb3 || v3 != "likely_true" || sc3 < 0.80 {
		t.Fatalf("expected verified readback logic finding to pass as likely_true, got score=%.3f verdict=%s hb=%v dbs=%+v", sc3, v3, hb3, dbs3)
	}

	// 4. Verify legacy on-disk vault (12 anchors) and legacy fg-v1-builtin auto-upgrade cleanly.
	s := newHarness2TestServer(t)
	st := s.evolutionState()
	legacyAnchors := defaultSeedGraderAnchors()[:12]
	if err := st.writeHarness2JSON(st.anchorVaultPath(), legacyAnchors); err != nil {
		t.Fatal(err)
	}
	legacySpec := defaultBuiltinFindingGrader()
	legacySpec.Rules = legacySpec.Rules[:len(legacySpec.Rules)-2]
	if err := st.writeHarness2JSON(st.gradersPath(), []FindingGraderSpec{legacySpec}); err != nil {
		t.Fatal(err)
	}
	active, anchors, err := s.activeFindingGrader()
	if err != nil {
		t.Fatalf("activeFindingGrader after legacy seed: %v", err)
	}
	if len(anchors) != 14 {
		t.Fatalf("expected legacy anchor vault to backfill to 14 anchors, got %d", len(anchors))
	}
	foundSoft, foundReadback := false, false
	for _, r := range active.Rules {
		if r.ID == "det-soft-error-200" {
			foundSoft = true
		}
		if r.ID == "det-missing-state-readback" {
			foundReadback = true
		}
	}
	if !foundSoft || !foundReadback {
		t.Fatalf("expected legacy fg-v1-builtin to auto-upgrade with logic rules, got soft=%v readback=%v", foundSoft, foundReadback)
	}
}

func TestPlannerGuardLogicPivotHints(t *testing.T) {
	g := &progressGuard{}
	for i := 0; i < plannerBlindspotMisses; i++ {
		g.observe(0, plannerNoProgressLimit)
	}
	stage, hint := g.pivotHint()
	if stage != "blindspot" || !strings.Contains(hint, "research_get_overview") || !strings.Contains(hint, "Tier 0") {
		t.Fatalf("unexpected blindspot hint: stage=%q hint=%q", stage, hint)
	}
	for i := plannerBlindspotMisses; i < plannerBrainstormMisses; i++ {
		g.observe(0, plannerNoProgressLimit)
	}
	stage, hint = g.pivotHint()
	if stage != "brainstorm" || !strings.Contains(hint, "auth_diff_readonly") {
		t.Fatalf("unexpected brainstorm hint: stage=%q hint=%q", stage, hint)
	}
	for i := 0; i < plannerFindingStallPivotStep; i++ {
		stage, hint = g.observeFindings(0)
	}
	if stage != "finding_stall" || !strings.Contains(hint, "Tier 0") || !strings.Contains(hint, "POST JSON") {
		t.Fatalf("unexpected finding_stall hint: stage=%q hint=%q", stage, hint)
	}
}

func TestInspectCandidatePostAndSoftErrorClassificationNoDB(t *testing.T) {
	// 1. Allowlisted read-only POST JSON queries pass and detect object IDs.
	for _, tc := range []struct {
		url      string
		body     string
		wantObj  bool
		wantSkip bool
		wantSign bool
	}{
		{"https://app.example.test/api/order/detail", `{"orderId":10042}`, true, false, false},
		{"https://app.example.test/api/order/getOrderDetail", `{"order_id":"ORD-1"}`, true, false, false},
		{"https://app.example.test/api/bill/queryList", `{"page":1,"size":20}`, false, false, false},
		{"https://app.example.test/api/order/updateDetail", `{"orderId":10042,"price":1}`, false, true, false},
		{"https://app.example.test/api/order/delete", `{"orderId":10042}`, false, true, false},
		{"https://app.example.test/api/order/pay", `{"orderId":10042}`, false, true, false},
		{"https://app.example.test/api/order/customAction", `{"orderId":10042}`, false, true, false},
		{"https://app.example.test/api/user/info", `{"password":"secret"}`, false, true, false},
		{"https://app.example.test/api/order/detail", `{"orderId":10042,"sign":"deadbeef"}`, false, false, true},
	} {
		cand := inspectCandidatePost(tc.url, "", "", "", tc.body, "application/json")
		if (cand.SkipReason != "") != tc.wantSkip {
			t.Fatalf("url=%s body=%s: got SkipReason=%q wantSkip=%v", tc.url, tc.body, cand.SkipReason, tc.wantSkip)
		}
		if cand.SignatureRequired != tc.wantSign {
			t.Fatalf("url=%s body=%s: got SignatureRequired=%v wantSign=%v", tc.url, tc.body, cand.SignatureRequired, tc.wantSign)
		}
		if !tc.wantSkip && !tc.wantSign && cand.HasObjectID != tc.wantObj {
			t.Fatalf("url=%s body=%s: got HasObjectID=%v wantObj=%v", tc.url, tc.body, cand.HasObjectID, tc.wantObj)
		}
	}

	// Non-JSON content-type must always skip.
	if c := inspectCandidatePost("https://app.example.test/api/order/detail", "", "", "", "orderId=1", "application/x-www-form-urlencoded"); c.SkipReason == "" {
		t.Fatalf("expected non-JSON POST to skip, got %+v", c)
	}

	// 2. End-to-end anonymous POST snapshot + soft-200 error envelope classification without PG.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.Method != http.MethodPost {
			w.WriteHeader(405)
			return
		}
		_, _ = w.Write([]byte(`{"code":40100,"success":false,"msg":"请先登录"}`))
	}))
	defer srv.Close()

	cand := inspectCandidatePost(srv.URL+"/api/order/detail", "", "", "", `{"orderId":10042}`, "application/json")
	anonSnap := fetchAnonymousSnapshot(context.Background(), srv.Client(), http.MethodPost, cand.URL, cand.Body, nil)
	if !anonSnap.cell.IsErrorBody {
		t.Fatalf("expected HTTP 200 soft-error anonymous POST to be marked IsErrorBody=true: %+v", anonSnap.cell)
	}

	baseMeta := authstate.Profile{ID: "p-a", Label: "账号A", Subject: "user_a", Role: "user"}
	compMeta := authstate.Profile{ID: "p-b", Label: "账号B", Subject: "user_b", Role: "user"}

	baseResp := authstate.Response{Status: 200, Data: map[string]any{"code": float64(0), "order_id": float64(10042), "owner": "user_a", "email": "alice@example.test", "amount": float64(19900)}}
	baseSnap := buildDiffSnapshot(baseMeta.ID, baseMeta.Label, baseMeta.Subject, baseMeta.Role, baseResp, nil)

	// Case A: User B gets identical private order -> idor_suspected
	idorSnap := buildDiffSnapshot(compMeta.ID, compMeta.Label, compMeta.Subject, compMeta.Role, baseResp, nil)
	idorSnap.cell.Similarity = snapshotSimilarity(baseSnap, idorSnap)
	resIDOR := classifyAuthDiffResult(cand, baseMeta, baseSnap, &anonSnap, []authstate.Profile{compMeta}, []diffSnapshot{idorSnap})
	if resIDOR.Method != "POST" || resIDOR.Verdict != "idor_suspected" || resIDOR.BodyExcerpt == "" {
		t.Fatalf("expected POST idor_suspected with BodyExcerpt, got %+v", resIDOR)
	}

	// Case B: User B gets HTTP 200 soft-error denial -> properly_blocked
	softDenyResp := authstate.Response{Status: 200, Data: map[string]any{"code": float64(40300), "success": false, "msg": "无权访问该订单"}}
	denySnap := buildDiffSnapshot(compMeta.ID, compMeta.Label, compMeta.Subject, compMeta.Role, softDenyResp, nil)
	if !denySnap.cell.IsErrorBody {
		t.Fatalf("expected soft-200 denial to mark IsErrorBody=true: %+v", denySnap.cell)
	}
	denySnap.cell.Similarity = snapshotSimilarity(baseSnap, denySnap)
	resBlocked := classifyAuthDiffResult(cand, baseMeta, baseSnap, &anonSnap, []authstate.Profile{compMeta}, []diffSnapshot{denySnap})
	if resBlocked.Verdict != "properly_blocked" {
		t.Fatalf("expected soft-200 denial -> properly_blocked, got %+v", resBlocked)
	}

	// 3. Verify built-in prompt upgrade content & legacy preservation constant.
	prompt := agent.BuiltinPromptSeeds()["auth_logic_tester"]
	for _, needle := range []string{"Tier 0", "Tier 2", "旁路四象限", "单不变量 3 步止损", "写后独立读回", "kb_search", "research_get_overview", "record_reflection"} {
		if !strings.Contains(prompt, needle) {
			t.Fatalf("auth_logic_tester prompt missing %q", needle)
		}
	}
	if agent.AuthLogicTesterLegacyPrompt == "" || agent.AuthLogicTesterLegacyPrompt == prompt {
		t.Fatalf("AuthLogicTesterLegacyPrompt must preserve distinct v1 default prompt")
	}
}

