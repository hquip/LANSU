package modelprofile

import (
	"testing"

	"xbai/config"
	models "xbai/scope"
)

func TestSelectByTaskScene(t *testing.T) {
	for _, tc := range []struct {
		name, input, purpose, want string
	}{
		{"routine", "列出文件并做快速初筛", "agent", "low"},
		{"logic", "分析越权与业务逻辑", "agent", "medium"},
		{"review", "审查重要改动", "self_review", "high"},
		{"deep", "核心资产全量深挖", "agent", "xhigh"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := Select(&models.Task{Input: tc.input}, tc.purpose)
			if got != tc.want {
				t.Fatalf("effort=%q want %q", got, tc.want)
			}
		})
	}
}

func TestAdaptivePreservesExplicitEffort(t *testing.T) {
	cfg := Adaptive(config.LLMConfig{ReasoningEffort: "low"}, &models.Task{Input: "审查核心资产"}, "self_review")
	if cfg.ReasoningEffort != "low" {
		t.Fatalf("explicit effort changed to %q", cfg.ReasoningEffort)
	}
}
