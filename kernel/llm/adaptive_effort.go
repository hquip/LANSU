package llm

import (
	"context"
	"strings"
)

type adaptiveEffortHintKey struct{}

// WithAdaptiveEffortHint attaches a recommended reasoning-effort tier
// ("low", "medium", or "high") for callers using a model profile configured
// with reasoning_effort="auto". Fixed profile tiers (e.g. explicit "low")
// are never overridden by this hint.
func WithAdaptiveEffortHint(ctx context.Context, tier string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	norm := normalizeAdaptiveTier(tier)
	if norm == "" {
		return ctx
	}
	return context.WithValue(ctx, adaptiveEffortHintKey{}, norm)
}

// AdaptiveEffortHintFrom extracts any adaptive effort tier hint from ctx.
func AdaptiveEffortHintFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	v, _ := ctx.Value(adaptiveEffortHintKey{}).(string)
	return normalizeAdaptiveTier(v)
}

func normalizeAdaptiveTier(tier string) string {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "low":
		return "low"
	case "medium", "med":
		return "medium"
	case "high", "xhigh", "max":
		return "high"
	default:
		return ""
	}
}

// StepDownAdaptiveEffort lowers a reasoning tier by one step for timeout or
// empty-output recovery: high -> medium -> low.
func StepDownAdaptiveEffort(tier string) string {
	switch strings.ToLower(strings.TrimSpace(tier)) {
	case "max", "xhigh", "high":
		return "medium"
	case "medium", "med":
		return "low"
	default:
		return ""
	}
}

// ResolveAdaptiveEffort turns configuredEffort="auto" into a concrete
// reasoning_effort tier ("low", "medium", or "high") using the caller's
// context hint plus request complexity and MaxTokens safety bounds.
// Any non-"auto" configuredEffort is returned untouched.
func ResolveAdaptiveEffort(ctx context.Context, configuredEffort string, r CompletionRequest) string {
	trimmed := strings.TrimSpace(configuredEffort)
	if !strings.EqualFold(trimmed, "auto") {
		return trimmed
	}

	if hint := AdaptiveEffortHintFrom(ctx); hint != "" {
		// Prevent hidden reasoning tokens from starving tiny output budgets.
		if hint == "high" && r.MaxTokens > 0 && r.MaxTokens < 2048 {
			return "medium"
		}
		if hint == "medium" && r.MaxTokens > 0 && r.MaxTokens < 800 {
			return "low"
		}
		return hint
	}

	totalChars := 0
	for _, s := range r.System {
		totalChars += len(s)
	}
	var tailText strings.Builder
	for i, m := range r.Messages {
		t := m.Text()
		totalChars += len(t)
		if i >= len(r.Messages)-2 {
			tailText.WriteString(" ")
			tailText.WriteString(t)
		}
	}
	tailLower := strings.ToLower(tailText.String())
	deepSignal := containsAnyFold(tailLower,
		"bypass", "exploit", "rce", "ssrf", "idor", "deserial", "sqli", "ssti", "oauth",
		"chain", "blocked", "exhausted", "pivot", "council", "verdict", "audit",
		"绕过", "利用链", "越权", "反序列化", "注入", "卡住", "合议", "裁决", "根因", "审计", "复测", "突破", "破局",
	)

	// Fast-path: tiny pings, connectivity probes, short simple prompts -> low.
	if len(r.Messages) <= 2 && totalChars < 1400 && !deepSignal {
		return "low"
	}
	// Early routine tool steps without failure/deep-analysis signals -> low.
	if len(r.Tools) > 0 && len(r.Messages) <= 4 && totalChars < 8000 && !deepSignal {
		return "low"
	}
	// Deep multi-turn / large-context exploitation or audit -> high (if budget allows).
	if deepSignal && (len(r.Messages) >= 10 || totalChars >= 18000) {
		if r.MaxTokens == 0 || r.MaxTokens >= 3072 {
			return "high"
		}
		return "medium"
	}
	// Default sweet spot for reasoning, planning, and mid-run tool analysis.
	if r.MaxTokens > 0 && r.MaxTokens < 800 {
		return "low"
	}
	return "medium"
}

func containsAnyFold(hay string, needles ...string) bool {
	for _, n := range needles {
		if strings.Contains(hay, n) {
			return true
		}
	}
	return false
}
