// Package llmprofile selects conservative model settings for different agent
// stages. Explicit user settings always win over automatic selection.
package modelprofile

import (
	"strings"

	"xbai/config"
	models "xbai/scope"
)

func Adaptive(base config.LLMConfig, task *models.Task, purpose string, extra ...string) config.LLMConfig {
	out := base
	effort := strings.ToLower(strings.TrimSpace(out.ReasoningEffort))
	if effort != "" && effort != "auto" {
		return out
	}
	out.ReasoningEffort = Select(task, purpose, extra...)
	return out
}

func Select(task *models.Task, purpose string, extra ...string) string {
	parts := []string{purpose}
	if task != nil {
		parts = append(parts, task.Input, task.Question)
		parts = append(parts, task.Stages...)
	}
	parts = append(parts, extra...)
	text := strings.ToLower(strings.Join(parts, "\n"))
	switch {
	case hasAny(text, "ultra", "xhigh", "maximum", "最高强度", "极限", "核心资产", "全量深挖"):
		return "xhigh"
	case hasAny(text, "review", "审查", "复核", "深挖", "最终", "重要", "critical", "self_review", "自审"):
		return "high"
	case hasAny(text, "vuln", "漏洞", "业务逻辑", "越权", "攻击链", "权限", "鉴权", "oauth", "sso", "jwt", "idor", "chain"):
		return "medium"
	default:
		return "low"
	}
}

func hasAny(text string, terms ...string) bool {
	for _, term := range terms {
		if strings.Contains(text, strings.ToLower(term)) {
			return true
		}
	}
	return false
}
