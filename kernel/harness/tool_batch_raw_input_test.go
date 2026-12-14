package harness

import (
	"context"
	"encoding/json"
	"testing"

	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
	sdktool "xbai/tool"
)

type unwrapOnlyDecorator struct{ sdktool.Tool }

func (d unwrapOnlyDecorator) Unwrap() sdktool.Tool { return d.Tool }

// A decorated raw-input tool repairs its own arguments; preflight must not reject
// the batch on the strict schema before the tool's normalizer runs.
func TestPreflightLetsDecoratedRawInputToolRepairItsArguments(t *testing.T) {
	inputs := []string{`{"hypotheses":{"question":"single object"}}`, `"{\"hypotheses\":[]}"`}
	var received []string
	repair := sdktool.Define(sdktool.Definition{Name: "save_progress", RawInput: true, Schema: map[string]any{"type": "object", "properties": map[string]any{"hypotheses": map[string]any{"type": "array"}}}, Execute: func(_ context.Context, raw json.RawMessage, _ *sdktool.ExecutionContext) (sdktool.Result, error) {
		received = append(received, string(raw))
		return sdktool.Text("repaired"), nil
	}})
	strict := &batchRecordingTool{name: "workspace_write_file"}
	registry := NewRegistry()
	registry.Register(unwrapOnlyDecorator{unwrapOnlyDecorator{repair}})
	registry.Register(strict)
	calls := 0
	provider := llm.ProviderFunc(func(context.Context, []llm.ChatMessage, []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		if calls == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "a", Name: "save_progress", Arguments: inputs[0]}, {ID: "b", Name: "save_progress", Arguments: inputs[1]}, {ID: "c", Name: strict.name, Arguments: `{"path":"x"}`}}}, nil
		}
		return &llm.Turn{Content: "done"}, nil
	})
	runner := &Runner{Provider: provider, Tools: registry, MaxContextChars: 1 << 20, LLMRetries: -1, Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
		return policy.Decision{Allowed: true}, nil
	})}
	if _, err := runner.Run(context.Background(), "system", "save", models.Scope{}); err != nil {
		t.Fatal(err)
	}
	if calls != 2 || len(received) != 2 || received[0] != inputs[0] || received[1] != inputs[1] || len(strict.args) != 1 {
		t.Fatalf("raw-input batch was rejected or rewritten: calls=%d received=%q strict=%d", calls, received, len(strict.args))
	}
}

// Strict tools behind the same decorator keep the schema preflight boundary.
func TestPreflightStillRejectsDecoratedStrictToolSchemaErrors(t *testing.T) {
	executed := 0
	strict := sdktool.Define(sdktool.Definition{Name: "strict_save", Schema: map[string]any{"type": "object", "properties": map[string]any{"hypotheses": map[string]any{"type": "array"}}}, Execute: func(context.Context, json.RawMessage, *sdktool.ExecutionContext) (sdktool.Result, error) {
		executed++
		return sdktool.Text("saved"), nil
	}})
	registry := NewRegistry()
	registry.Register(unwrapOnlyDecorator{strict})
	turn := &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "a", Name: "strict_save", Arguments: `{"hypotheses":{"question":"x"}}`}}}
	runner := &Runner{Tools: registry}
	if err := runner.preflightToolBatch(turn); err == nil || executed != 0 {
		t.Fatalf("strict schema preflight bypassed: err=%v executed=%d", err, executed)
	}
}
