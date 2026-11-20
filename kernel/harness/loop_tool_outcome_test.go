package harness

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	policy "xbai/permission"
	models "xbai/scope"
)

type outcomeFixtureTool struct {
	testTool
	output  string
	failure error
}

func (t *outcomeFixtureTool) Call(context.Context, string, models.Scope) (string, error) {
	t.called = true
	return t.output, t.failure
}

func TestRunnerToolOutcomeRecordsActualFailureAndPreservesRecovery(t *testing.T) {
	for _, fixture := range []struct {
		name, output string
		failure      error
		outcome      string
	}{
		{"actual_failure", "", errors.New("offline fixture tool unavailable"), "failed"},
		{"success_with_error_words", "error: this is ordinary inspected text; connection refused", nil, "succeeded"},
	} {
		t.Run(fixture.name, func(t *testing.T) {
			tool := &outcomeFixtureTool{testTool: testTool{name: "offline_fixture", effects: policy.Effects{policy.EffectRead}}, output: fixture.output, failure: fixture.failure}
			registry := NewRegistry()
			registry.Register(tool)
			provider := &sequenceProvider{toolName: "offline_fixture", toolArgs: `{}`}
			var result Step
			runner := &Runner{Provider: provider, Tools: registry, LLMRetries: -1, Emit: func(step Step) {
				if step.Kind == StepToolResult {
					result = step
				}
			}}
			final, err := runner.Run(context.Background(), "system", "inspect the offline fixture", models.Scope{})
			if err != nil || final != "DONE" || !tool.called || result.Outcome != fixture.outcome || result.Tool != "offline_fixture" || result.StepNo != 1 {
				t.Fatalf("final=%q err=%v result=%+v", final, err, result)
			}
			if result.Kind != StepToolResult {
				t.Fatal("recoverable tool failure became fatal", result)
			}
			raw, err := json.Marshal(result)
			if err != nil || !strings.Contains(string(raw), `"outcome":"`+fixture.outcome+`"`) {
				t.Fatal(string(raw), err)
			}
			if provider.calls != 2 || provider.result != result.Text {
				t.Fatal("tool result was not available to the recovery turn", provider, result)
			}
		})
	}
}
