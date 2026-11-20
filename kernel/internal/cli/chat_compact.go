package cliapp

import (
	"fmt"
	"strings"

	xbai "xbai/agentcore"
	agentloop "xbai/harness"
)

// chatCompactTargetDivisor sets how much headroom an explicit /compact leaves:
// the saved transcript is folded until it fits in this fraction of the context
// budget, so the next turn does not immediately compact again.
const chatCompactTargetDivisor = 2

// chatCompactSummarizer mirrors the runner's choice of working-memory
// summarizer so an explicit /compact produces the same kind of memory an
// automatic compaction would. Without a usable model configuration the
// deterministic summary is used.
func chatCompactSummarizer(st *state) agentloop.Summarizer {
	if st == nil || st.cfg == nil {
		return nil
	}
	cfg := st.cfg.LLM
	if !cfg.Enabled || !cfg.CompactionLLMSummary || strings.TrimSpace(cfg.Model) == "" {
		return nil
	}
	return agentloop.NewLLMSummarizer(providerFor(cfg))
}

// formatCompactOutcome renders the /compact result for the interactive stream:
// what changed, how full the context is before and after, and the state of the
// persistent runtime summary.
func formatCompactOutcome(result xbai.CompactSessionResult, limitChars, compactedEvents int, summaryErr string) string {
	percent := func(chars int) string {
		if chars <= 0 {
			return "0%"
		}
		pct, ok := contextPercent(chars, limitChars)
		if !ok {
			return "?"
		}
		return fmt.Sprintf("%d%%", pct)
	}
	var b strings.Builder
	if result.Changed {
		fmt.Fprintf(&b, "已压缩会话上下文：%d → %d 字符（上下文 %s → %s），消息 %d → %d，较早回合已折叠进工作记忆；运行时摘要 events=%d",
			result.BeforeChars, result.AfterChars, percent(result.BeforeChars), percent(result.AfterChars),
			result.BeforeMessages, result.AfterMessages, compactedEvents)
	} else {
		fmt.Fprintf(&b, "会话上下文无需压缩：%d 字符（上下文 %s），没有可折叠的较早回合；运行时摘要 events=%d",
			result.BeforeChars, percent(result.BeforeChars), compactedEvents)
	}
	if summaryErr != "" {
		fmt.Fprintf(&b, "（运行时摘要刷新失败：%s）", summaryErr)
	}
	b.WriteString("\n")
	return b.String()
}
