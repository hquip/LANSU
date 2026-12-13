package llm

import (
	"encoding/json"
	"testing"

	"xbai/config"
)

func TestSyncTurnProtocolToolArgsPreservesSignedThinking(t *testing.T) {
	cfg := config.LLMConfig{Provider: "anthropic", BaseURL: "https://api.anthropic.com", Model: "claude-sonnet-4"}
	turn, err := decodeAnthropicTurn([]byte(`{"stop_reason":"tool_use","content":[{"type":"thinking","thinking":"plan","signature":"sig-abc"},{"type":"tool_use","id":"tu_1","name":"probe","input":{"timeout":"30"}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	bindProtocol(turn, cfg)

	// Simulate preflightToolBatch scalar coercion ("30" -> 30).
	turn.ToolCalls[0].Arguments = `{"timeout":30}`
	SyncTurnProtocolToolArgs(turn, "tu_1", `{"timeout":30}`)

	msg := AssistantMessage(turn)
	migrated := MigrateMessages([]ChatMessage{msg}, cfg)
	if migrated[0].Protocol == nil {
		t.Fatal("expected Protocol to survive MigrateMessages after SyncTurnProtocolToolArgs")
	}
	items := replayProtocol(migrated[0], "anthropic")
	if len(items) != 2 || items[0]["type"] != "thinking" || items[0]["signature"] != "sig-abc" {
		t.Fatalf("expected signed thinking + coerced tool_use preserved, got %+v", items)
	}
	inMap, _ := items[1]["input"].(map[string]any)
	if inMap["timeout"] != float64(30) {
		t.Fatalf("expected coerced numeric timeout in replayed tool_use, got %+v", items[1]["input"])
	}
}

func TestPreserveThinkingProtocolOnRejectedToolBatch(t *testing.T) {
	cfg := config.LLMConfig{Provider: "anthropic", BaseURL: "https://api.anthropic.com", Model: "claude-sonnet-4"}
	turn, err := decodeAnthropicTurn([]byte(`{"stop_reason":"tool_use","content":[{"type":"thinking","thinking":"secret","signature":"sig-1"},{"type":"tool_use","id":"bad","name":"x","input":{}}]}`))
	if err != nil {
		t.Fatal(err)
	}
	bindProtocol(turn, cfg)

	sanitized := ChatMessage{
		Role:      "assistant",
		Content:   turn.Content,
		ToolCalls: []ToolCall{{ID: "rejected_1_1", Name: "x", Arguments: "{}"}},
	}
	sanitized.Protocol = PreserveThinkingProtocol(turn.Protocol, sanitized)
	items := replayProtocol(sanitized, "anthropic")
	if len(items) != 2 || items[0]["type"] != "thinking" || items[1]["id"] != "rejected_1_1" {
		t.Fatalf("expected thinking preserved with sanitized placeholder tool_use, got %+v", items)
	}
}

func TestAnthropicPayloadThinkingAndTemperatureRules(t *testing.T) {
	payload := anthropicPayload(config.LLMConfig{
		Model:           "claude-sonnet-4",
		MaxTokens:       64000,
		Temperature:     0.2,
		ThinkingType:    "enabled",
		ReasoningEffort: "xhigh",
	}, []ChatMessage{
		{Role: "system", Content: "static rules", CacheBoundary: true},
		{Role: "system", Content: ""},
		{Role: "user", Content: "hi"},
	}, nil)

	if _, hasTemp := payload["temperature"]; hasTemp {
		t.Fatal("temperature must be omitted when Anthropic thinking is enabled")
	}
	thinking, ok := payload["thinking"].(map[string]any)
	if !ok || thinking["budget_tokens"] != 16384 {
		t.Fatalf("expected xhigh budget_tokens=16384, got %+v", payload["thinking"])
	}
	sysBlocks, ok := payload["system"].([]map[string]any)
	if !ok || len(sysBlocks) != 1 || sysBlocks[0]["text"] != "static rules" {
		t.Fatalf("expected empty system block skipped, got %+v", payload["system"])
	}

	// Small max_tokens <= 1024 must not send thinking:{type:enabled} without budget_tokens.
	smallPayload := anthropicPayload(config.LLMConfig{
		Model:        "claude-sonnet-4",
		MaxTokens:    1024,
		Temperature:  0.5,
		ThinkingType: "enabled",
	}, []ChatMessage{{Role: "user", Content: "hi"}}, nil)
	if _, hasThinking := smallPayload["thinking"]; hasThinking {
		t.Fatalf("expected thinking omitted when maxTokens <= 1024, got %+v", smallPayload["thinking"])
	}
	if smallPayload["temperature"] != float64(0.5) && smallPayload["temperature"] != float32(0.5) {
		t.Fatalf("expected temperature kept when thinking not active, got %T %v", smallPayload["temperature"], smallPayload["temperature"])
	}
}

func TestMergeUsagePreservesPositiveInputAndCacheCounts(t *testing.T) {
	base := map[string]any{
		"input_tokens":            float64(1500),
		"cache_read_input_tokens": float64(1200),
		"output_tokens":           float64(10),
	}
	delta := map[string]any{
		"input_tokens":            float64(0),
		"cache_read_input_tokens": json.Number("0"),
		"output_tokens":           float64(250),
	}
	merged := mergeUsage(base, delta)
	if merged["input_tokens"] != float64(1500) || merged["cache_read_input_tokens"] != float64(1200) || merged["output_tokens"] != float64(250) {
		t.Fatalf("mergeUsage clobbered positive counts with zero: %+v", merged)
	}
}
