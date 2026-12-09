package harness

import (
	"strings"
	"time"

	"xbai/llm"
)

const maxTelemetrySpans = 256

// ToolStat aggregates per-tool activity across a run.
type ToolStat struct {
	Calls   int   `json:"calls"`
	Errors  int   `json:"errors"`
	Blocked int   `json:"blocked"`
	Millis  int64 `json:"millis"`
}

// PhaseTelemetry decomposes total wall-clock time across queue wait, context
// compaction, model calls (including TTFT), and tool execution so sporadic
// stalls can be attributed directly without reproducing against a live model.
type PhaseTelemetry struct {
	QueueWait      time.Duration `json:"queue_wait"`
	QueueWaitMS    int64         `json:"queue_wait_ms"`
	CompactionTime time.Duration `json:"compaction_time"`
	CompactionMS   int64         `json:"compaction_ms"`
	ModelTime      time.Duration `json:"model_time"`
	ModelMS        int64         `json:"model_ms"`
	ModelTTFT      time.Duration `json:"model_ttft,omitempty"`
	FirstTokenMS   int64         `json:"first_token_ms,omitempty"`
	ToolTime       time.Duration `json:"tool_time"`
	ToolMS         int64         `json:"tool_ms"`
}

// PhaseSpan records one bounded timing segment inside a run.
type PhaseSpan struct {
	Kind         string    `json:"kind"` // queue | compact | model | tool
	Step         int       `json:"step"`
	Attempt      int       `json:"attempt,omitempty"`
	Name         string    `json:"name,omitempty"`
	StartedAt    time.Time `json:"started_at"`
	DurationMS   int64     `json:"duration_ms"`
	FirstTokenMS int64     `json:"first_token_ms,omitempty"`
	Outcome      string    `json:"outcome,omitempty"`
	Error        string    `json:"error,omitempty"`
}

// RunMetrics is a snapshot of a run's aggregate telemetry.
type RunMetrics struct {
	SharedBudget    BudgetUsage         `json:"shared_budget"`
	Steps           int                 `json:"steps"`
	ModelCalls      int                 `json:"model_calls"` // Provider invocations, including failed attempts.
	ToolCalls       int                 `json:"tool_calls"`
	Compactions     int                 `json:"compactions"`
	StreamRollbacks int                 `json:"stream_rollbacks"`
	SteerInjected   int                 `json:"steer_injected,omitempty"`
	FollowUpsRun    int                 `json:"follow_ups_run,omitempty"`
	Usage           llm.TokenUsage      `json:"usage"`
	Tools           map[string]ToolStat `json:"tools,omitempty"`
	Phases          PhaseTelemetry          `json:"phases"`
	Spans           []PhaseSpan             `json:"spans,omitempty"`
	LastBudget      *ContextBudgetBreakdown `json:"last_budget,omitempty"`
	Elapsed         time.Duration           `json:"elapsed"`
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

func (r *Runner) appendSpanLocked(span PhaseSpan) {
	if len(r.phaseSpans) >= maxTelemetrySpans {
		copy(r.phaseSpans, r.phaseSpans[1:])
		r.phaseSpans[len(r.phaseSpans)-1] = span
		return
	}
	r.phaseSpans = append(r.phaseSpans, span)
}

func (r *Runner) recordQueueWait(step, attempt int, started time.Time, d time.Duration, err error) {
	if r == nil {
		return
	}
	r.metricsMu.Lock()
	defer r.metricsMu.Unlock()
	r.phases.QueueWait += d
	r.phases.QueueWaitMS = r.phases.QueueWait.Milliseconds()
	span := PhaseSpan{Kind: "queue", Step: step, Attempt: attempt, StartedAt: started.UTC(), DurationMS: d.Milliseconds(), Outcome: "ok"}
	if err != nil {
		span.Outcome = "error"
		span.Error = clamp(err.Error(), 200)
	}
	r.appendSpanLocked(span)
}

func (r *Runner) recordCompactionPhase(step int, kind string, started time.Time, d time.Duration, changed bool, err error) {
	if r == nil {
		return
	}
	r.metricsMu.Lock()
	defer r.metricsMu.Unlock()
	r.phases.CompactionTime += d
	r.phases.CompactionMS = r.phases.CompactionTime.Milliseconds()
	if !changed && err == nil && d < time.Millisecond {
		return
	}
	outcome := "noop"
	if changed {
		outcome = "compacted"
	}
	span := PhaseSpan{Kind: "compact", Step: step, Name: kind, StartedAt: started.UTC(), DurationMS: d.Milliseconds(), Outcome: outcome}
	if err != nil {
		span.Outcome = "error"
		span.Error = clamp(err.Error(), 200)
	}
	r.appendSpanLocked(span)
}

func (r *Runner) recordModelPhase(step, attempt int, model string, started time.Time, d, ttft time.Duration, err error) {
	if r == nil {
		return
	}
	r.metricsMu.Lock()
	defer r.metricsMu.Unlock()
	r.phases.ModelTime += d
	r.phases.ModelMS = r.phases.ModelTime.Milliseconds()
	if ttft > 0 {
		r.phases.ModelTTFT += ttft
		r.phases.FirstTokenMS = r.phases.ModelTTFT.Milliseconds()
	}
	span := PhaseSpan{
		Kind:         "model",
		Step:         step,
		Attempt:      attempt,
		Name:         strings.TrimSpace(model),
		StartedAt:    started.UTC(),
		DurationMS:   d.Milliseconds(),
		FirstTokenMS: ttft.Milliseconds(),
		Outcome:      "ok",
	}
	if err != nil {
		span.Outcome = "error"
		span.Error = clamp(err.Error(), 200)
	}
	r.appendSpanLocked(span)
}

func (r *Runner) recordToolCall(name, result string, d time.Duration) {
	r.recordToolCallStep(r.stepsRun, name, result, time.Now().Add(-d), d)
}

func (r *Runner) recordToolCallStep(step int, name, result string, started time.Time, d time.Duration) {
	r.metricsMu.Lock()
	defer r.metricsMu.Unlock()
	st := r.toolStat(name)
	r.Budget.recordTool(name, result, d, false)
	st.Calls++
	st.Millis += d.Milliseconds()
	r.phases.ToolTime += d
	r.phases.ToolMS = r.phases.ToolTime.Milliseconds()
	trimmed := strings.TrimSpace(result)
	outcome := "ok"
	errText := ""
	if strings.HasPrefix(trimmed, "error:") || strings.HasPrefix(trimmed, "blocked:") {
		st.Errors++
		outcome = "error"
		errText = clamp(trimmed, 200)
	}
	r.appendSpanLocked(PhaseSpan{
		Kind:       "tool",
		Step:       step,
		Name:       name,
		StartedAt:  started.UTC(),
		DurationMS: d.Milliseconds(),
		Outcome:    outcome,
		Error:      errText,
	})
}

func (r *Runner) recordToolBlocked(name string) {
	r.metricsMu.Lock()
	defer r.metricsMu.Unlock()
	r.toolStat(name).Blocked++
	r.Budget.recordTool(name, "", 0, true)
}

func (r *Runner) recordLastBudget(bd ContextBudgetBreakdown) {
	r.metricsMu.Lock()
	cp := bd
	r.lastBudget = &cp
	r.metricsMu.Unlock()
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
	spans := append([]PhaseSpan(nil), r.phaseSpans...)
	var lastBudget *ContextBudgetBreakdown
	if r.lastBudget != nil {
		cp := *r.lastBudget
		lastBudget = &cp
	}
	return RunMetrics{
		SharedBudget:    r.Budget.Snapshot(),
		Steps:           r.stepsRun,
		ModelCalls:      r.modelCalls,
		ToolCalls:       total,
		Compactions:     r.compactions,
		StreamRollbacks: r.streamRollbacks,
		SteerInjected:   r.steerInjected,
		FollowUpsRun:    r.followUpsRun,
		Usage:           r.totalUsage,
		Tools:           tools,
		Phases:          r.phases,
		Spans:           spans,
		LastBudget:      lastBudget,
		Elapsed:         elapsed,
	}
}
