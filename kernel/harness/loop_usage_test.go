package harness

import (
	"testing"

	"xbai/llm"
)

func TestEmitUsageSummary(t *testing.T) {
	var steps []Step
	r := &Runner{Emit: func(s Step) { steps = append(steps, s) }}
	r.totalUsage = llm.TokenUsage{Input: 100, Output: 50, CacheRead: 400, Total: 550}
	r.emitUsageSummary()
	if len(steps) != 1 {
		t.Fatalf("want 1 usage step, got %d", len(steps))
	}
	if steps[0].Kind != StepUsage {
		t.Fatalf("want StepUsage, got %s", steps[0].Kind)
	}
	if steps[0].Text == "" {
		t.Fatalf("usage summary text is empty")
	}
}

func TestEmitUsageSummaryNoUsage(t *testing.T) {
	var steps []Step
	r := &Runner{Emit: func(s Step) { steps = append(steps, s) }}
	r.emitUsageSummary()
	if len(steps) != 0 {
		t.Fatalf("want no step when usage is zero, got %d", len(steps))
	}
}

func TestTotalUsageAccumulates(t *testing.T) {
	r := &Runner{}
	r.totalUsage = r.totalUsage.Add(llm.NormalizeUsage(map[string]any{
		"input_tokens": float64(10), "output_tokens": float64(5),
	}))
	r.totalUsage = r.totalUsage.Add(llm.NormalizeUsage(map[string]any{
		"input_tokens": float64(20), "output_tokens": float64(7),
	}))
	got := r.TotalUsage()
	if got.Input != 30 || got.Output != 12 {
		t.Fatalf("unexpected accumulated usage: %+v", got)
	}
}
