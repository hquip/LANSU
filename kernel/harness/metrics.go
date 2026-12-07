package harness

import (
	"strings"
	"time"

	"xbai/llm"
)

// ToolStat aggregates per-tool activity across a run.
type ToolStat struct {
	Calls   int   `json:"calls"`
	Errors  int   `json:"errors"`
	Blocked int   `json:"blocked"`
	Millis  int64 `json:"millis"`
}

// RunMetrics is a snapshot of a run's aggregate telemetry.
type RunMetrics struct {
	SharedBudget    BudgetUsage         `json:"shared_budget"`
	Steps           int                 `json:"steps"`
	ModelCalls      int                 `json:"model_calls"` // Provider invocations, including failed attempts.
	ToolCalls       int                 `json:"tool_calls"`
	Compactions     int                 `json:"compactions"`
	StreamRollbacks int                 `json:"stream_rollbacks"`
	Usage           llm.TokenUsage      `json:"usage"`
	Tools           map[string]ToolStat `json:"tools,omitempty"`
	Elapsed         time.Duration       `json:"elapsed"`
}

func (r *Runner) toolStat(name string) *ToolStat {
	if r.toolStats == nil {
		r.toolStats = map[string]*ToolStat{}
	}
	st := r.toolStats[name]
	if st == nil {
		st = &ToolStat{}
		r.toolStats[name] = st
	}
	return st
}

func (r *Runner) recordToolCall(name, result string, d time.Duration) {
	r.metricsMu.Lock()
	defer r.metricsMu.Unlock()
	st := r.toolStat(name)
	r.Budget.recordTool(name, result, d, false)
	st.Calls++
	st.Millis += d.Milliseconds()
	trimmed := strings.TrimSpace(result)
	if strings.HasPrefix(trimmed, "error:") || strings.HasPrefix(trimmed, "blocked:") {
		st.Errors++
	}
}

func (r *Runner) recordToolBlocked(name string) {
	r.metricsMu.Lock()
	defer r.metricsMu.Unlock()
	r.toolStat(name).Blocked++
	r.Budget.recordTool(name, "", 0, true)
}

// Metrics returns a snapshot of the run's telemetry. It is safe to call after
// Run returns.
func (r *Runner) Metrics() RunMetrics {
	if r == nil {
		return RunMetrics{Tools: map[string]ToolStat{}}
	}
	r.metricsMu.Lock()
	defer r.metricsMu.Unlock()
	tools := make(map[string]ToolStat, len(r.toolStats))
	total := 0
	for name, st := range r.toolStats {
		tools[name] = *st
		total += st.Calls
	}
	var elapsed time.Duration
	if !r.startedAt.IsZero() {
		elapsed = time.Since(r.startedAt)
	}
	return RunMetrics{
		SharedBudget:    r.Budget.Snapshot(),
		Steps:           r.stepsRun,
		ModelCalls:      r.modelCalls,
		ToolCalls:       total,
		Compactions:     r.compactions,
		StreamRollbacks: r.streamRollbacks,
		Usage:           r.totalUsage,
		Tools:           tools,
		Elapsed:         elapsed,
	}
}
