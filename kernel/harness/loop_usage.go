package harness

import (
	"fmt"

	"xbai/llm"
)

// TotalUsage returns the accumulated, provider-neutral token usage for the run.
func (r *Runner) TotalUsage() llm.TokenUsage {
	if r == nil {
		return llm.TokenUsage{}
	}
	return r.totalUsage
}

// emitUsageSummary emits a one-line token summary at the end of a run. It is a
// no-op when no usage was reported, e.g. providers that omit usage.
func (r *Runner) emitUsageSummary() {
	if r == nil {
		return
	}
	u := r.totalUsage
	if u.Total == 0 {
		u.Total = u.TotalInput() + u.Output
	}
	if u.Total == 0 {
		return
	}
	r.emit(Step{
		Kind: StepUsage,
		Text: fmt.Sprintf("tokens input=%d output=%d cache_read=%d cache_write=%d total=%d cache_hit=%.0f%%",
			u.Input, u.Output, u.CacheRead, u.CacheWrite, u.Total, u.CacheHitRatio()*100),
	})
}
