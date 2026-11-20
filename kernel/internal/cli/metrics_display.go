package cliapp

import (
	"fmt"
	"strings"
	"time"

	xbai "xbai/agentcore"
	agentloop "xbai/harness"
)

// recordRunMetrics folds a completed main-agent run's telemetry into the
// session totals surfaced by /cost. Skipped or empty runs are ignored so the
// run counter reflects real model activity rather than no-op invocations.
func (a *App) recordRunMetrics(m agentloop.RunMetrics) {
	if m.Steps == 0 && m.ModelCalls == 0 && m.ToolCalls == 0 {
		return
	}
	a.sessionUsage = a.sessionUsage.Add(m.Usage)
	a.lastMetrics = m
	a.runCount++
}

// defaultContextChars mirrors agentloop's default MaxContextChars so the status
// gauge still has a budget when the model config leaves it unset.
const defaultContextChars = 120000

// noteContextUsage records how full the model context is after a run: the
// transcript size measured against the compaction budget. The interactive
// status line turns this into the "上下文 X%" gauge.
func (a *App) noteContextUsage(st *state, result xbai.Result) {
	a.contextLimitChars = contextBudget(st)
	working := result.WorkingTranscript
	if len(working) == 0 {
		working = result.Transcript
	}
	a.lastContextChars = agentloop.MessageChars(working)
}

// noteSessionContext refreshes the gauge when a chat command switches sessions
// (/new, /clear, /resume) instead of running a turn. A brand-new or not-yet
// persisted session has no saved transcript, so the gauge resets to empty;
// resuming an existing thread re-measures its stored messages, which are exactly
// what the next turn seeds the model with, so the status line stops advertising
// the previous session's fill level.
func (a *App) noteSessionContext(st *state, sessionID string) {
	a.contextLimitChars = contextBudget(st)
	a.lastContextChars = 0
	if st == nil || strings.TrimSpace(sessionID) == "" {
		return
	}
	if rec, err := xbai.LoadSession(st.sessionDir, sessionID); err == nil && rec != nil {
		a.lastContextChars = agentloop.MessageChars(rec.Messages)
	}
}

// contextBudget is the compaction budget the gauge measures against: the
// configured MaxContextChars, or the shared default when it is unset.
func contextBudget(st *state) int {
	if st != nil && st.cfg != nil && st.cfg.LLM.MaxContextChars > 0 {
		return st.cfg.LLM.MaxContextChars
	}
	return defaultContextChars
}

// contextPercent converts a transcript size into a whole percentage of the
// budget, clamped to 1..100 so a tiny transcript never reads 0% and a
// transcript measured just before compaction never exceeds 100%. ok is false
// when either side is unknown.
func contextPercent(usedChars, limitChars int) (int, bool) {
	if usedChars <= 0 || limitChars <= 0 {
		return 0, false
	}
	pct := int(int64(usedChars) * 100 / int64(limitChars))
	if pct < 1 {
		pct = 1
	}
	if pct > 100 {
		pct = 100
	}
	return pct, true
}

// compactionNotice is the parsed form of agentloop.CompactionNoticeFormat, the
// StepUsage the runner emits whenever it folds older rounds mid-run.
type compactionNotice struct {
	beforeChars    int
	afterChars     int
	beforeMessages int
	afterMessages  int
	memoryChars    int
}

// parseCompactionNotice recognizes the runner's compaction notice among the
// other usage lines. Anything else is reported unchanged by the caller.
func parseCompactionNotice(text string) (compactionNotice, bool) {
	var n compactionNotice
	count, err := fmt.Sscanf(strings.TrimSpace(text), agentloop.CompactionNoticeFormat,
		&n.beforeChars, &n.afterChars, &n.beforeMessages, &n.afterMessages, &n.memoryChars)
	if err != nil || count != 5 {
		return compactionNotice{}, false
	}
	return n, true
}

// formatCompactionNotice renders an automatic compaction for the interactive
// stream in the user's language: fill level before and after against the
// budget when it is known, and how many messages were folded into the working
// memory. Long tasks lose track of details at exactly this moment, so the
// event deserves to be visible rather than buried in an English metrics line.
func formatCompactionNotice(n compactionNotice, limitChars int) string {
	before, okBefore := contextPercent(n.beforeChars, limitChars)
	after, okAfter := contextPercent(n.afterChars, limitChars)
	if okBefore && okAfter {
		return fmt.Sprintf("上下文已自动压缩 %d%% → %d%%（%d → %d 字符，消息 %d → %d，工作记忆 %d 字符，较早回合已折叠）",
			before, after, n.beforeChars, n.afterChars, n.beforeMessages, n.afterMessages, n.memoryChars)
	}
	return fmt.Sprintf("上下文已自动压缩 %d → %d 字符（消息 %d → %d，工作记忆 %d 字符，较早回合已折叠）",
		n.beforeChars, n.afterChars, n.beforeMessages, n.afterMessages, n.memoryChars)
}

// formatContextGauge renders the "上下文 X%" indicator from the last run's
// transcript size relative to the compaction budget. It returns "" when either
// side is unknown so the status line simply omits the gauge.
func formatContextGauge(usedChars, limitChars int) string {
	pct, ok := contextPercent(usedChars, limitChars)
	if !ok {
		return ""
	}
	return fmt.Sprintf("上下文 %d%%", pct)
}

// formatRunDuration renders a turn's wall-clock time for the completion line:
// whole seconds once it is past a second, milliseconds below that so a fast
// turn does not read as "0s".
func formatRunDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	return d.Round(time.Second).String()
}
