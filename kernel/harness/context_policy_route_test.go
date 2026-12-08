package harness

import (
	"testing"

	"xbai/config"
)

func TestTokenThresholdFollowsRoutedModel(t *testing.T) {
	r := &Runner{ContextWindowTokens: 200000, Cfg: config.LLMConfig{Model: "claude-sonnet-4-5", MaxTokens: 4096}}
	primary := r.tokenThreshold()
	r.lastInputTokens, r.lastEstimatedTokens = 900, 300

	r.noteRoutedModel("claude-sonnet-4-5")
	if got := r.tokenThreshold(); got != primary {
		t.Fatalf("primary model must keep configured window: %d != %d", got, primary)
	}
	if r.lastInputTokens != 900 {
		t.Fatal("first observation of the primary must keep calibration")
	}

	r.noteRoutedModel("deepseek-chat")
	fallback := r.tokenThreshold()
	if want := 65536 - 4096 - 65536/20; fallback != want {
		t.Fatalf("fallback threshold = %d, want %d", fallback, want)
	}
	if r.lastInputTokens != 0 || r.lastEstimatedTokens != 0 {
		t.Fatal("route switch must drop stale calibration")
	}

	r.noteRoutedModel("claude-sonnet-4-5")
	if got := r.tokenThreshold(); got != primary {
		t.Fatalf("switching back must restore primary budget: %d != %d", got, primary)
	}
}

func TestTokenThresholdClampsOutputReserveToRoutedModel(t *testing.T) {
	r := &Runner{ContextWindowTokens: 200000, Cfg: config.LLMConfig{Model: "claude-sonnet-4-5", MaxTokens: 32000}}
	r.noteRoutedModel("claude-sonnet-4-5")
	r.noteRoutedModel("deepseek-chat")
	if want := 65536 - 8192 - 65536/20; r.tokenThreshold() != want {
		t.Fatalf("threshold = %d, want %d", r.tokenThreshold(), want)
	}
}

func TestUnknownRoutedModelKeepsConfiguredWindow(t *testing.T) {
	r := &Runner{ContextWindowTokens: 50000, Cfg: config.LLMConfig{Model: "primary-x", MaxTokens: 1000}}
	before := r.tokenThreshold()
	r.noteRoutedModel("primary-x")
	r.noteRoutedModel("custom-unlisted-model")
	if r.tokenThreshold() != before {
		t.Fatal("unknown fallback must keep the configured window")
	}
}
