package subagent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"xbai/config"
	"xbai/harness"
	"xbai/llm"
	models "xbai/scope"
)

func TestSubagentOutputSchemaAutoRepairsAndValidates(t *testing.T) {
	calls := 0
	prov := llm.ProviderFunc(func(_ context.Context, msgs []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		if calls == 1 {
			return &llm.Turn{Content: "Here is prose instead of JSON", FinishReason: "stop"}, nil
		}
		return &llm.Turn{
			Content:      "```json\n{\"vulnerable\":true,\"severity\":\"high\",\"evidence_id\":7}\n```",
			FinishReason: "stop",
		}, nil
	})
	sp := &InProcessSpawner{
		Provider: prov,
		Cfg:      config.LLMConfig{Model: "fixture"},
		MaxSteps: 4,
	}
	schema := map[string]any{
		"type":     "object",
		"required": []string{"vulnerable", "severity", "evidence_id"},
		"properties": map[string]any{
			"vulnerable":  map[string]any{"type": "boolean"},
			"severity":    map[string]any{"type": "string", "enum": []string{"low", "medium", "high", "critical"}},
			"evidence_id": map[string]any{"type": "integer"},
		},
	}

	out, err := sp.Spawn(context.Background(), SubagentRequest{
		Name:         "logic-verifier",
		Goal:         "verify IDOR",
		OutputSchema: schema,
	})
	if err != nil {
		t.Fatalf("Spawn failed: %v", err)
	}
	if calls != 2 {
		t.Fatalf("expected 1 repair turn (2 calls total), got %d", calls)
	}
	var parsed map[string]any
	if err := json.Unmarshal([]byte(out), &parsed); err != nil {
		t.Fatalf("expected canonical JSON output, got %q: %v", out, err)
	}
	if parsed["severity"] != "high" {
		t.Fatalf("unexpected parsed output: %+v", parsed)
	}
}

func TestSubagentOutputSchemaFailsAfterRepairExhausted(t *testing.T) {
	prov := llm.ProviderFunc(func(_ context.Context, _ []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		return &llm.Turn{Content: `{"wrong_key":123}`, FinishReason: "stop"}, nil
	})
	sp := &InProcessSpawner{
		Provider: prov,
		Cfg:      config.LLMConfig{Model: "fixture"},
		MaxSteps: 5,
	}
	schema := map[string]any{
		"type":     "object",
		"required": []string{"ok"},
		"properties": map[string]any{
			"ok": map[string]any{"type": "boolean"},
		},
	}
	_, err := sp.Spawn(context.Background(), SubagentRequest{
		Name:         "bad-child",
		Goal:         "return ok",
		OutputSchema: schema,
	})
	if err == nil || !strings.Contains(err.Error(), "output_schema") {
		t.Fatalf("expected output_schema validation failure, got: %v", err)
	}
}

func TestCoordinatorPopulatesStructuredOutput(t *testing.T) {
	schema := map[string]any{
		"type":     "object",
		"required": []string{"count"},
		"properties": map[string]any{
			"count": map[string]any{"type": "integer"},
		},
	}
	c := &Coordinator{
		Spawn: func(_ context.Context, _ SubagentRequest) (string, error) {
			return "```json\n{\"count\":3}\n```", nil
		},
	}
	res := c.Run(context.Background(), []SubagentRequest{
		{TaskID: "t1", Name: "counter", Goal: "count", OutputSchema: schema},
	})
	if len(res) != 1 || res[0].Error != "" {
		t.Fatalf("unexpected results: %+v", res)
	}
	if string(res[0].StructuredOutput) != `{"count":3}` {
		t.Fatalf("expected StructuredOutput={\"count\":3}, got %s", string(res[0].StructuredOutput))
	}
}

func TestSubagentInheritsParentTTSRStreamRules(t *testing.T) {
	calls := 0
	prov := llm.ProviderFunc(func(_ context.Context, _ []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		calls++
		if calls == 1 {
			return &llm.Turn{Content: "FORBIDDEN_CHILD_MARKER", FinishReason: "stop"}, nil
		}
		return &llm.Turn{Content: "clean child output", FinishReason: "stop"}, nil
	})
	sp := &InProcessSpawner{
		Provider: prov,
		Cfg:      config.LLMConfig{Model: "fixture"},
		MaxSteps: 3,
		StreamRules: []harness.StreamRule{
			{
				ID:          "child-no-marker",
				Pattern:     `FORBIDDEN_CHILD_MARKER`,
				Instruction: "Do not emit FORBIDDEN_CHILD_MARKER.",
			},
		},
		MaxStreamRollbacks: 2,
	}
	out, err := sp.Spawn(context.Background(), SubagentRequest{
		Name:  "child-ttsr",
		Goal:  "produce clean answer",
		Scope: models.Scope{},
	})
	if err != nil {
		t.Fatalf("Spawn failed: %v", err)
	}
	if calls != 2 || out != "clean child output" {
		t.Fatalf("expected TTSR rollback in child (calls=%d out=%q)", calls, out)
	}
}
