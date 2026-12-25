package agent

import (
	"context"
	"encoding/json"
	"errors"
	"iter"
	"strings"
	"testing"

	"xbai/llm"
	"xbai/session"
)

type stubJudgeProvider struct {
	reply string
	err   error
	calls int
}

func (p *stubJudgeProvider) Complete(_ context.Context, _ llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	p.calls++
	if p.err != nil {
		return llm.ChatMessage{}, "", llm.TokenUsage{}, p.err
	}
	return llm.ChatMessage{Role: llm.RoleAssistant, Content: p.reply}, "end_turn", llm.TokenUsage{}, nil
}

func (p *stubJudgeProvider) Stream(_ context.Context, _ llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestParseFindingJudgeVerdict(t *testing.T) {
	v, err := parseFindingJudgeVerdict("```json\n{\"verdict\":\"junk\",\"score\":18,\"adjusted_severity\":\"low\",\"reason\":\"仅暴露公开 OpenAPI 文档，无未授权业务影响\"}\n```")
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if v.Verdict != "junk" || v.Score != 18 || v.AdjustedSeverity != "low" {
		t.Fatalf("unexpected parsed verdict: %+v", v)
	}

	v2, err := parseFindingJudgeVerdict(`{"verdict":"needs_proof","score":45,"reason":"注释中的管理员密码未验证可登录","missing_proof":"请使用该口令请求登录接口并附带 200 成功会话证据"}`)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}
	if v2.Verdict != "needs_proof" || v2.MissingProof == "" {
		t.Fatalf("unexpected needs_proof verdict: %+v", v2)
	}

	if _, err := parseFindingJudgeVerdict("not json at all"); err == nil {
		t.Fatal("expected error for malformed judge response")
	}
}

func TestNewLLMFindingJudgeVerdictsAndFailOpen(t *testing.T) {
	// 1. Junk verdict
	junkProv := &stubJudgeProvider{reply: `{"verdict":"junk","score":12,"reason":"纯前端测试参数，无实际安全危害"}`}
	judge := NewLLMFindingJudge(func(context.Context) (llm.RequestProvider, string, bool) {
		return junkProv, "test-model", true
	})
	v, err := judge(context.Background(), FindingJudgeInput{
		TaskGoal:  "打穿作战拿shell",
		VulnClass: "information_disclosure",
		Name:      "前端 bundle 暴露 dev 参数",
		Severity:  "medium",
		Summary:   "bundle 中包含 dev=true 配置",
	})
	if err != nil || v == nil || v.Verdict != "junk" || v.Score != 12 {
		t.Fatalf("expected junk verdict, got v=%+v err=%v", v, err)
	}

	// 2. Fail-open on provider error
	errProv := &stubJudgeProvider{err: errors.New("upstream 503")}
	failOpenJudge := NewLLMFindingJudge(func(context.Context) (llm.RequestProvider, string, bool) {
		return errProv, "test-model", true
	})
	v, err = failOpenJudge(context.Background(), FindingJudgeInput{Name: "真实 RCE"})
	if err != nil || v != nil {
		t.Fatalf("expected fail-open (nil, nil) on provider error, got v=%+v err=%v", v, err)
	}

	// 3. Respects RuntimeOptions FindingJudge=false toggle
	off := false
	ctxOff := session.WithRuntimeResolver(context.Background(), func(context.Context) (session.RuntimeOptions, error) {
		cfg := session.DefaultRuntimeOptions()
		cfg.FindingJudge = &off
		return cfg, nil
	})
	beforeCalls := junkProv.calls
	v, err = judge(ctxOff, FindingJudgeInput{Name: "任意漏洞"})
	if err != nil || v != nil || junkProv.calls != beforeCalls {
		t.Fatalf("expected judge skipped when FindingJudge=false, got v=%+v err=%v calls=%d", v, err, junkProv.calls)
	}
}

func TestCheckExcludedLowValueFindingOpenAPIDoc(t *testing.T) {
	reason, blocked := CheckExcludedLowValueFinding(
		"information_disclosure",
		"vortexgames.bet Game Server API 3.6.1 匿名可读 OpenAPI 文档（187 端点）",
		"GET /openapi.json 返回 200 暴露接口 schema 文档",
		"HTTP/1.1 200 OK\n{\"openapi\":\"3.0.1\"}",
		"挖掘授权站点高价值安全漏洞",
	)
	if !blocked || !strings.Contains(reason, "OpenAPI") {
		t.Fatalf("expected standalone OpenAPI doc finding blocked, got blocked=%v reason=%q", blocked, reason)
	}

	// Same OpenAPI doc with real unauthorized secret/data exploit must pass.
	if reason, blocked := CheckExcludedLowValueFinding(
		"access_control",
		"通过 OpenAPI 文档发现 /admin/export 未授权读取全部用户明文密码与数据",
		"未授权读取 50000 条用户记录，返回 200 敏感用户数据",
		"HTTP/1.1 200 OK ...",
		"挖掘授权站点高价值安全漏洞",
	); blocked {
		t.Fatalf("expected real unauthorized data read to pass, got blocked reason=%q", reason)
	}

	// Ensure severityRank & FindingJudgeVerdict JSON round-trip cleanly.
	raw, _ := json.Marshal(FindingJudgeVerdict{Verdict: "high_value", Score: 91, AdjustedSeverity: "medium", Reason: "ok"})
	parsed, err := parseFindingJudgeVerdict(string(raw))
	if err != nil || parsed.Verdict != "high_value" || judgeSeverityRank("high") <= judgeSeverityRank(parsed.AdjustedSeverity) {
		t.Fatalf("unexpected severity/round-trip check: parsed=%+v err=%v", parsed, err)
	}
}
