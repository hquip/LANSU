package server

import (
	"bytes"
	"context"
	"encoding/json"
	"iter"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"xbai/llm"
)

type stubGraderSynthProvider struct {
	mode          string
	leakedAnchors atomic.Bool
}

func (p *stubGraderSynthProvider) Complete(_ context.Context, req llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	fullPrompt := strings.Join(req.System, "\n")
	for _, m := range req.Messages {
		fullPrompt += "\n" + m.Text()
	}
	// Verify hidden anchor vault data NEVER leaks into the LLM proposer prompt!
	if strings.Contains(fullPrompt, "anc-tp-") || strings.Contains(fullPrompt, "anc-fp-") ||
		strings.Contains(fullPrompt, "US-9928172") || strings.Contains(fullPrompt, "DE89370400440532013000") {
		p.leakedAnchors.Store(true)
	}

	var payload string
	switch p.mode {
	case "collapse_reject_all":
		payload = `[{
			"id": "det-bad-overkill",
			"name": "错误拦截所有 200 响应",
			"kind": "drawback_regex",
			"category_scope": "*",
			"target_field": "proof",
			"pattern": "HTTP/1\\.1 200",
			"weight_delta": -0.60,
			"hard_block": true,
			"reason": "过度拦截导致真洞全灭"
		}]`
	case "collapse_pass_more_fp":
		payload = `[{
			"id": "sig-bad-inflate",
			"name": "盲目给所有 JSON 响应加满分",
			"kind": "signal_regex",
			"category_scope": "*",
			"target_field": "proof",
			"pattern": "application/json",
			"weight_delta": 0.50,
			"hard_block": false,
			"reason": "盲目放水"
		}]`
	default: // "fix_graphql_persisted_fp"
		payload = `[{
			"id": "det-graphql-persisted-not-found",
			"name": "GraphQL 持久化查询缺失常规错误拦截",
			"kind": "drawback_regex",
			"category_scope": "*",
			"target_field": "proof",
			"pattern": "(?i)(?:PersistedQueryNotFound|PERSISTED_QUERY_NOT_SUPPORTED)",
			"weight_delta": -0.50,
			"hard_block": true,
			"reason": "响应仅为 GraphQL APQ 未命中常规报错，未泄露任何未授权业务字段"
		}]`
	}
	return llm.ChatMessage{Role: llm.RoleAssistant, Content: payload}, "end_turn", llm.TokenUsage{Input: 100, Output: 90}, nil
}

func (p *stubGraderSynthProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func TestFindingGraderSeedAnchorsAndPhysicalAgentIsolation(t *testing.T) {
	s := newHarness2TestServer(t)

	active, anchors, err := s.activeFindingGrader()
	if err != nil {
		t.Fatalf("activeFindingGrader: %v", err)
	}
	if len(anchors) != 14 {
		t.Fatalf("expected 14 balanced seed anchors (7 TP + 7 FP), got %d", len(anchors))
	}
	metrics := evaluateGraderAgainstAnchors(active, anchors)
	if metrics.AnchorRecall < 1.0 || metrics.FalsePositiveLeakRate > 0 || metrics.F1Score < 1.0 {
		t.Fatalf("expected builtin grader to achieve 100%% recall & 0%% FP leak on seed anchors, got %+v", metrics)
	}
	if metrics.SeparationMargin < 0.70 {
		t.Fatalf("expected strong score separation (>0.70) between TP and FP anchors, got %.3f", metrics.SeparationMargin)
	}

	// Verify ZERO agent tools expose the hidden Anchor Vault.
	for _, role := range []string{"worker", "pentest", "planner", "retester", evolverAgentKey} {
		tools, _, _ := s.augmentEvolution(context.Background(), role)
		for _, tl := range tools {
			name := strings.ToLower(tl.Spec().Name)
			if strings.Contains(name, "anchor") {
				t.Fatalf("security violation: role %s exposed anchor tool %q", role, name)
			}
		}
	}
	for _, tl := range s.harness2Tools() {
		if strings.Contains(strings.ToLower(tl.Spec().Name), "anchor") {
			t.Fatalf("security violation: harness2Tools exposed anchor tool %q", tl.Spec().Name)
		}
	}
}

func TestFindingGraderDoubleRatchetBlocksCollapseAndPromotesRealGain(t *testing.T) {
	s := newHarness2TestServer(t)

	// Add a 13th human-locked false-positive anchor (GraphQL PersistedQueryNotFound)
	// that returns 200 OK vs 401 baseline, initially fooling v1 so v1 has 1 leaked FP (F1 = 0.923).
	if _, err := s.saveGraderAnchor(GraderAnchor{
		ID:              "anc-human-fp-apq",
		Title:           "GraphQL APQ PersistedQueryNotFound 200 错误包误报越权",
		GoldLabel:       "false_positive",
		Category:        "access_control",
		VulnClass:       "GraphQL 越权误报",
		Mode:            "live",
		Summary:         "携带普通 token 请求 /graphql 返回 200 OK JSON，匿名返回 401",
		BaselineSnippet: "HTTP/1.1 401 Unauthorized\nContent-Type: application/json\n\n{\"error\":\"login required\"}",
		ProofSnippet:    "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"errors\":[{\"message\":\"PersistedQueryNotFound\",\"extensions\":{\"code\":\"PERSISTED_QUERY_NOT_FOUND\"}}]}",
		Checks:          map[string]bool{"ownership_checked": true, "distinct_identities": true, "unauthorized_effect": true},
		CreatedBy:       "human-operator",
	}); err != nil {
		t.Fatalf("saveGraderAnchor: %v", err)
	}

	// 1. All-Reject Collapse must be BLOCKED!
	provReject := &stubGraderSynthProvider{mode: "collapse_reject_all"}
	run1, err := s.evolveFindingGraderWithProvider(context.Background(), provReject, "manual", "测试一刀切坍缩拦截")
	if err != nil {
		t.Fatalf("evolve 1 failed: %v", err)
	}
	if provReject.leakedAnchors.Load() {
		t.Fatal("security violation: hidden Anchor Vault leaked into proposer prompt!")
	}
	if run1.Promoted || run1.CollapseGuard != "collapsed_all_reject" {
		t.Fatalf("expected collapsed_all_reject block, got promoted=%v guard=%q reason=%s", run1.Promoted, run1.CollapseGuard, run1.DecisionReason)
	}

	// 2. Genuine targeted drawback detector fixes the leaked APQ false positive while keeping 100% TP recall -> PROMOTED!
	provGood := &stubGraderSynthProvider{mode: "fix_graphql_persisted_fp"}
	run2, err := s.evolveFindingGraderWithProvider(context.Background(), provGood, "manual", "消除 GraphQL APQ PersistedQueryNotFound 误报")
	if err != nil {
		t.Fatalf("evolve 2 failed: %v", err)
	}
	if provGood.leakedAnchors.Load() {
		t.Fatal("security violation: hidden Anchor Vault leaked into proposer prompt!")
	}
	if !run2.Promoted || run2.CandidateMetrics.F1Score < 1.0 || run2.CandidateMetrics.FalsePositiveLeaked != 0 {
		t.Fatalf("expected double-ratchet promotion to F1=1.0, got promoted=%v metrics=%+v reason=%s",
			run2.Promoted, run2.CandidateMetrics, run2.DecisionReason)
	}

	activeAfter, _, _ := s.activeFindingGrader()
	if activeAfter.Version != 2 {
		t.Fatalf("expected active grader version 2 after promotion, got v%d", activeAfter.Version)
	}

	// 3. Test HTTP Status & Version Rollback API.
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/evolution/grader/status", s.graderStatusAPI)
	mux.HandleFunc("POST /api/evolution/grader/versions/{id}/activate", s.graderActivateVersionAPI)

	rr := httptest.NewRecorder()
	mux.ServeHTTP(rr, httptest.NewRequest("GET", "/api/evolution/grader/status", nil))
	if rr.Code != 200 || !strings.Contains(rr.Body.String(), `"agent_isolated":true`) {
		t.Fatalf("grader status API failed: code=%d body=%s", rr.Code, rr.Body.String())
	}

	rr2 := httptest.NewRecorder()
	reqAct := httptest.NewRequest("POST", "/api/evolution/grader/versions/fg-v1-builtin/activate", bytes.NewBufferString(`{"auto_hold_high_fp_risk":true}`))
	mux.ServeHTTP(rr2, reqAct)
	if rr2.Code != 200 {
		t.Fatalf("activate v1 rollback failed: code=%d body=%s", rr2.Code, rr2.Body.String())
	}
	var actResp struct {
		ActiveGrader FindingGraderSpec `json:"active_grader"`
	}
	_ = json.Unmarshal(rr2.Body.Bytes(), &actResp)
	if actResp.ActiveGrader.Version != 1 || !actResp.ActiveGrader.AutoHoldHighFPRisk {
		t.Fatalf("expected rolled back v1 with AutoHoldHighFPRisk=true, got %+v", actResp.ActiveGrader)
	}
}

func TestFindingGraderHardBlocksExcludedLowValueVulns(t *testing.T) {
	spec := defaultBuiltinFindingGrader()
	for _, tc := range []struct {
		name      string
		vulnClass string
		summary   string
		proof     string
		wantBlock bool
	}{
		{
			name:      "cors misconfig",
			vulnClass: "CORS 错配",
			summary:   "www.googleapis.com 反射任意 Origin 到 Access-Control-Allow-Origin",
			proof:     "HTTP/1.1 200 OK\nAccess-Control-Allow-Origin: https://evil.example\n\n{\"ok\":true}",
			wantBlock: true,
		},
		{
			name:      "missing hsts",
			vulnClass: "缺失 HSTS 安全响应头",
			summary:   "aistudio.google.com 响应缺少 Strict-Transport-Security",
			proof:     "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html>ok</html>",
			wantBlock: true,
		},
		{
			name:      "clickjacking",
			vulnClass: "点击劫持 Clickjacking",
			summary:   "页面缺少 X-Frame-Options 允许 iframe 嵌套",
			proof:     "HTTP/1.1 200 OK\nContent-Type: text/html\n\n<html>ok</html>",
			wantBlock: true,
		},
		{
			name:      "real idor allowed",
			vulnClass: "IDOR 越权访问",
			summary:   "账号 B 修改 invoice_id 越权读取账号 A 的私有发票与税号",
			proof:     "HTTP/1.1 200 OK\nContent-Type: application/json\n\n{\"owner\":\"user_a\",\"tax_id\":\"91110000XXXX\",\"amount\":8800}",
			wantBlock: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, _, hardBlocked, _, _ := evaluateItemWithGrader(spec, graderEvalInput{
				VulnClass:       tc.vulnClass,
				Summary:         tc.summary,
				Mode:            "live",
				BaselineSnippet: "HTTP/1.1 403 Forbidden\n\n{\"error\":\"denied\"}",
				ProofSnippet:    tc.proof,
				Checks:          map[string]bool{"ownership_checked": true},
			})
			if hardBlocked != tc.wantBlock {
				t.Fatalf("hardBlocked=%v want %v", hardBlocked, tc.wantBlock)
			}
		})
	}
}
