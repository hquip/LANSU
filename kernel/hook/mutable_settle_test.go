package hook

import (
	"context"
	"strings"
	"testing"

	"xbai/llm"
)

func TestMutableHooksCapabilitiesNoiseReducerAndBeforeSettle(t *testing.T) {
	reg := NewExtensionRegistry()

	// Fail-closed capability enforcement
	if err := reg.AddInterceptor(Interceptor{
		Name: "bad-ctx",
		RewriteModelMessages: func(_ context.Context, _ int, m []llm.ChatMessage) []llm.ChatMessage {
			return m
		},
	}); err == nil {
		t.Fatalf("expected RewriteModelMessages without CapContextRewrite to fail")
	}
	if err := reg.AddInterceptor(Interceptor{
		Name: "bad-res",
		RewriteToolResult: func(_ context.Context, _ llm.ToolCall, r string) string {
			return r
		},
	}); err == nil {
		t.Fatalf("expected RewriteToolResult without CapToolResultRewrite to fail")
	}
	if err := reg.AddInterceptor(Interceptor{
		Name: "bad-settle",
		BeforeSettle: func(_ context.Context, _ SettleRequest) SettleDecision {
			return SettleDecision{Continue: true}
		},
	}); err == nil {
		t.Fatalf("expected BeforeSettle without CapSettleGate to fail")
	}

	// Valid interceptors
	if err := reg.AddInterceptor(NewToolResultNoiseReducer(NoiseReducerOptions{MinBytes: 64})); err != nil {
		t.Fatal(err)
	}
	if err := reg.AddInterceptor(Interceptor{
		Name:         "ctx-tagger",
		Capabilities: []Capability{CapContextRewrite},
		RewriteModelMessages: func(_ context.Context, step int, msgs []llm.ChatMessage) []llm.ChatMessage {
			if len(msgs) > 0 {
				msgs[len(msgs)-1].Content += " [ctx-rewritten]"
			}
			return msgs
		},
	}); err != nil {
		t.Fatal(err)
	}
	if err := reg.AddInterceptor(Interceptor{
		Name:         "evidence-settle-gate",
		Capabilities: []Capability{CapSettleGate},
		BeforeSettle: func(_ context.Context, req SettleRequest) SettleDecision {
			if !strings.Contains(req.Final, "VERIFIED") {
				return SettleDecision{Continue: true, InjectPrompt: "Include VERIFIED proof before closing."}
			}
			return SettleDecision{}
		},
	}); err != nil {
		t.Fatal(err)
	}

	h := Compose(reg.BuildHooks(), &Hooks{})

	// 1. Noise reducer strips massive style/svg/data-uri while keeping signal
	noisyHTML := "HTTP/1.1 200 OK\n<html><head><style>" + strings.Repeat("body{color:red}", 30) + "</style></head>" +
		"<body><svg>" + strings.Repeat("<path d='M0 0'/>", 20) + "</svg>" +
		"<img src='data:image/png;base64," + strings.Repeat("A", 200) + "'/>" +
		"<form action='/admin/transfer'></form></body></html>"
	cleaned := h.RunRewriteToolResult(context.Background(), llm.ToolCall{Name: "http_get"}, noisyHTML)
	if len(cleaned) >= len(noisyHTML) {
		t.Fatalf("expected denoised output shorter than input (%d >= %d)", len(cleaned), len(noisyHTML))
	}
	if !strings.Contains(cleaned, "/admin/transfer") || !strings.Contains(cleaned, "[noise-reducer:") {
		t.Fatalf("expected signal preserved and reduction tag added: %q", cleaned)
	}

	// 2. Context rewrite mutates cloned copy only
	orig := []llm.ChatMessage{llm.UserText("scan /api")}
	rewritten := h.RunRewriteModelMessages(context.Background(), 1, orig)
	if orig[0].Content != "scan /api" {
		t.Fatalf("original slice was mutated")
	}
	if !strings.HasSuffix(rewritten[0].Content, "[ctx-rewritten]") {
		t.Fatalf("expected rewritten context, got %q", rewritten[0].Content)
	}

	// 3. BeforeSettle vetoes unverified final and allows verified final
	dec1 := h.RunBeforeSettle(context.Background(), SettleRequest{Final: "probably vulnerable"})
	if !dec1.Continue || !strings.Contains(dec1.InjectPrompt, "VERIFIED") {
		t.Fatalf("expected settle veto, got %+v", dec1)
	}
	dec2 := h.RunBeforeSettle(context.Background(), SettleRequest{Final: "VERIFIED SQLi PoC"})
	if dec2.Continue {
		t.Fatalf("expected verified final allowed, got %+v", dec2)
	}
}
