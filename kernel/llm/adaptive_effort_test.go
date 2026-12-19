package llm

import (
	"context"
	"strings"
	"testing"
)

func TestResolveAdaptiveEffortFixedValuesUntouched(t *testing.T) {
	req := CompletionRequest{Messages: []ChatMessage{UserText("ping")}}
	if got := ResolveAdaptiveEffort(context.Background(), "", req); got != "" {
		t.Fatalf("empty effort changed to %q", got)
	}
	if got := ResolveAdaptiveEffort(WithAdaptiveEffortHint(context.Background(), "high"), "low", req); got != "low" {
		t.Fatalf("fixed low effort should not be overridden, got %q", got)
	}
}

func TestResolveAdaptiveEffortAutoByHintAndComplexity(t *testing.T) {
	// Explicit context hints
	if got := ResolveAdaptiveEffort(WithAdaptiveEffortHint(context.Background(), "low"), "auto", CompletionRequest{}); got != "low" {
		t.Fatalf("hint low -> %q", got)
	}
	if got := ResolveAdaptiveEffort(WithAdaptiveEffortHint(context.Background(), "high"), "auto", CompletionRequest{MaxTokens: 4096}); got != "high" {
		t.Fatalf("hint high with 4096 max tokens -> %q", got)
	}
	// Tiny MaxTokens budget caps high down to medium so hidden reasoning doesn't starve output.
	if got := ResolveAdaptiveEffort(WithAdaptiveEffortHint(context.Background(), "high"), "auto", CompletionRequest{MaxTokens: 1200}); got != "medium" {
		t.Fatalf("hint high with tiny budget should cap to medium, got %q", got)
	}

	// No hint: short ping -> low
	if got := ResolveAdaptiveEffort(context.Background(), "auto", CompletionRequest{
		Messages: []ChatMessage{UserText("hi")},
	}); got != "low" {
		t.Fatalf("short ping should resolve to low, got %q", got)
	}

	// No hint: deep security prompt -> medium
	if got := ResolveAdaptiveEffort(context.Background(), "auto", CompletionRequest{
		Messages: []ChatMessage{UserText("请分析该接口的 IDOR 越权绕过与 SSRF 利用链")},
		MaxTokens: 4096,
	}); got != "medium" {
		t.Fatalf("medium deep security prompt -> %q", got)
	}

	// No hint: long multi-turn + deep signal -> high
	longMsgs := make([]ChatMessage, 12)
	for i := range longMsgs {
		longMsgs[i] = UserText(strings.Repeat("step ", 20))
	}
	longMsgs[11] = UserText("卡住两轮了，请做根因分析并给出 RCE 突破方案")
	if got := ResolveAdaptiveEffort(context.Background(), "auto", CompletionRequest{
		Messages:  longMsgs,
		MaxTokens: 6144,
	}); got != "high" {
		t.Fatalf("long multi-turn deep prompt should resolve to high, got %q", got)
	}

	// Step-down sequence
	if StepDownAdaptiveEffort("high") != "medium" || StepDownAdaptiveEffort("medium") != "low" || StepDownAdaptiveEffort("low") != "" {
		t.Fatalf("unexpected step-down sequence")
	}
}
