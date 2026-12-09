package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"xbai/harness"
	"xbai/hook"
	"xbai/llm"
	"xbai/scope"
	"xbai/session"
	actool "xbai/tool"
	"xbai/transcript"
)

func TestBuildTurnModelSelectorAdaptiveAndExplicitModes(t *testing.T) {
	fastProv := &autoTitleProvider{reply: "fast"}
	fast := AuxFastModel{Provider: fastProv, Model: "claude-haiku-4-5"}

	// Explicit thinking modes override cleanly.
	offSel := BuildTurnModelSelector("claude-sonnet-4-6", "off", fast, false)
	decOff := offSel(context.Background(), harness.TurnModelRequest{StepNo: 1})
	if decOff.ThinkingType != "disabled" || decOff.RequestProvider != nil {
		t.Fatalf("expected thinking=disabled on primary, got %+v", decOff)
	}

	highSel := BuildTurnModelSelector("claude-sonnet-4-6", "high", fast, false)
	decHigh := highSel(context.Background(), harness.TurnModelRequest{StepNo: 1})
	if decHigh.ThinkingType != "enabled" || decHigh.ReasoningEffort != "high" {
		t.Fatalf("expected thinking=enabled effort=high, got %+v", decHigh)
	}

	// Adaptive mode on task-router: shallow recon -> fast provider; signal/deep -> primary router (Model=="").
	workerSel := BuildTurnModelSelector("task-router", "", fast, true)
	if workerSel == nil {
		t.Fatalf("expected non-nil adaptive selector for worker with aux fast model")
	}
	recon := workerSel(context.Background(), harness.TurnModelRequest{StepNo: 1, EstimatedTokens: 2000})
	if recon.RequestProvider != fastProv || recon.Model != "claude-haiku-4-5" {
		t.Fatalf("expected shallow recon on fast aux provider, got %+v", recon)
	}

	signal := workerSel(context.Background(), harness.TurnModelRequest{
		StepNo:     2,
		RecentText: "HTTP 500 SQLSTATE[42000] syntax error near id",
	})
	if signal.RequestProvider != nil || signal.Model != "" || signal.ThinkingType != "enabled" {
		t.Fatalf("expected security signal escalation to primary router (Model empty, RequestProvider nil), got %+v", signal)
	}

	settle := workerSel(context.Background(), harness.TurnModelRequest{StepNo: 8, Settling: true})
	if settle.RequestProvider != fastProv || settle.Model != "claude-haiku-4-5" {
		t.Fatalf("expected settlement wrap-up back on fast aux provider, got %+v", settle)
	}
}

func TestSummarizeAbandonedBranch(t *testing.T) {
	p := &autoTitleProvider{reply: "- 尝试绕过 /admin 触发 403 WAF\n- 建议改查 /api/v2/export"}
	got, err := SummarizeAbandonedBranch(context.Background(), p, "user: test admin\nassistant: 403 forbidden")
	if err != nil {
		t.Fatalf("SummarizeAbandonedBranch failed: %v", err)
	}
	if !strings.Contains(got, "/api/v2/export") {
		t.Fatalf("unexpected branch summary: %q", got)
	}
	if _, err := SummarizeAbandonedBranch(context.Background(), nil, "digest"); err == nil {
		t.Fatalf("expected error on nil provider")
	}
}

func TestFreshEyeVerifyToolAndEvidenceSettleGate(t *testing.T) {
	// selectFreshEyeReadTools must strip write/finding tools.
	mk := func(name string) actool.Tool {
		return actool.Define(actool.Definition{
			Name:   name,
			Schema: map[string]any{"type": "object"},
			Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
				return actool.Text("ok"), nil
			},
		})
	}
	filtered := selectFreshEyeReadTools([]actool.Tool{
		mk("Read"),
		mk("IndexAttackSurface"),
		mk("report_finding"),
		mk("Write"),
		mk("traffic_get"),
	})
	if len(filtered) != 3 {
		t.Fatalf("expected 3 safe read tools, got %d", len(filtered))
	}

	// VerifyFreshEye tool returns structured verdict JSON.
	faux := &autoTitleProvider{
		reply: "VERDICT: REFUTED\nReplayed /api/item/2 with low-priv cookie and got HTTP 403 Forbidden.",
	}
	verifyTool := NewFreshEyeVerifyTool(faux, t.TempDir(), filtered, true)
	out, err := verifyTool.Call(context.Background(), `{
		"title":"IDOR on /api/item",
		"target":"https://app.test/api/item/2",
		"hypothesis":"Missing object owner check",
		"reproduction_steps":"GET /api/item/2 with user B cookie"
	}`, scope.Scope{})
	if err != nil {
		t.Fatalf("unexpected tool error: %v", err)
	}
	var verdict session.VerificationVerdict
	if err := json.Unmarshal([]byte(out), &verdict); err != nil {
		t.Fatalf("invalid verdict json %q: %v", out, err)
	}
	if verdict.Status != session.VerdictRefuted {
		t.Fatalf("expected REFUTED, got %+v", verdict)
	}

	// Evidence settle gate fires once on unverified high/critical claim, then allows clean exit.
	tracker := &workerEvidenceTracker{}
	gate := tracker.settleInterceptor()
	d1 := gate.BeforeSettle(context.Background(), hook.SettleRequest{
		Final: "已确认存在高危 SQL注入 (SQLi) 漏洞，建议修复。",
	})
	if !d1.Continue || !strings.Contains(d1.InjectPrompt, "verify_claim_fresh_eye") {
		t.Fatalf("expected settle gate to pause unverified critical claim, got %+v", d1)
	}
	// Second settle attempt must not loop infinitely.
	d2 := gate.BeforeSettle(context.Background(), hook.SettleRequest{
		Final: "已确认存在高危 SQL注入 (SQLi) 漏洞，建议修复。",
	})
	if d2.Continue {
		t.Fatalf("expected settle gate to fire at most once per run, got %+v", d2)
	}

	// When evidence was written, gate stays silent.
	tracker2 := &workerEvidenceTracker{}
	tracker2.observeToolResult("report_finding", "finding saved", false)
	d3 := tracker2.settleInterceptor().BeforeSettle(context.Background(), hook.SettleRequest{
		Final: "已确认存在 RCE 漏洞并写入报告。",
	})
	if d3.Continue {
		t.Fatalf("expected gate not to fire when report_finding already succeeded, got %+v", d3)
	}
}

func TestRewindResumedDeadEnd(t *testing.T) {
	tx := transcript.NewConversationStore(t.TempDir())
	sid := "exp1-worker-i99"
	w := tx.Writer(sid, "", "")
	if err := w.Checkpoint([]llm.ChatMessage{
		llm.UserText("probe /api/orders"),
		{Role: llm.RoleAssistant, Content: "Found /api/orders endpoint returning 200 OK with order_id field."},
		{Role: llm.RoleAssistant, Content: "Attempt 1 failed: 403 Forbidden - Blocked by WAF"},
		{Role: llm.RoleAssistant, Content: "Attempt 2 failed: 403 Forbidden - Blocked by WAF"},
		{Role: llm.RoleAssistant, Content: "Attempt 3 failed: 403 Forbidden - Blocked by WAF"},
	}); err != nil {
		t.Fatal(err)
	}

	s := session.NewSession(session.Options{
		Provider:   &autoTitleProvider{reply: "ok"},
		Transcript: tx,
		SessionID:  sid,
	})
	defer s.Close()
	if err := s.ResumeIfPresent(sid); err != nil {
		t.Fatal(err)
	}
	res, stalledN, rewound := rewindResumedDeadEnd(context.Background(), s, tx, sid, 3)
	if !rewound || stalledN < 3 {
		t.Fatalf("expected automatic dead-end rewind, got rewound=%v stalledN=%d", rewound, stalledN)
	}
	if !strings.Contains(res.Summary, "403 Forbidden") {
		t.Fatalf("expected branch summary to preserve failure lesson, got %q", res.Summary)
	}
}

func TestDefaultCacheWarmingConfig(t *testing.T) {
	cfg := defaultCacheWarmingConfig("claude-sonnet-4-6")
	if cfg == nil {
		t.Fatalf("expected cache warming config for claude-sonnet-4-6")
	}
	if cfg.Pricing.CacheReadPerMillion <= 0 || cfg.Pricing.CacheWritePerMillion <= cfg.Pricing.CacheReadPerMillion {
		t.Fatalf("expected split cache read/write pricing, got %+v", cfg.Pricing)
	}
	if none := defaultCacheWarmingConfig("unknown-local-model-xyz"); none != nil {
		t.Fatalf("expected nil cache warming config for unknown model, got %+v", none)
	}
}
