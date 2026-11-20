package llm

import (
	"testing"

	"xbai/config"
)

func TestAnthropicPayloadPromptCacheOn(t *testing.T) {
	cfg := config.LLMConfig{Model: "claude-x", PromptCache: true, Temperature: -1}
	messages := []ChatMessage{
		{Role: "system", Content: "sys"},
		{Role: "user", Content: "hello"},
	}
	tools := []ToolSpec{{Name: "t1"}, {Name: "t2"}}
	payload := anthropicPayload(cfg, messages, tools)

	sys, ok := payload["system"].([]any)
	if !ok || len(sys) == 0 {
		t.Fatalf("system not converted to cache-marked array: %#v", payload["system"])
	}
	if _, ok := sys[len(sys)-1].(map[string]any)["cache_control"]; !ok {
		t.Fatalf("system missing cache_control")
	}

	tl := payload["tools"].([]map[string]any)
	if _, ok := tl[len(tl)-1]["cache_control"]; !ok {
		t.Fatalf("last tool missing cache_control")
	}
	if _, ok := tl[0]["cache_control"]; ok {
		t.Fatalf("only the last tool should be marked")
	}
}

func TestAnthropicPayloadPromptCacheOff(t *testing.T) {
	cfg := config.LLMConfig{Model: "claude-x", PromptCache: false, Temperature: -1}
	messages := []ChatMessage{{Role: "user", Content: "hello"}}
	payload := anthropicPayload(cfg, messages, nil)

	msgs := payload["messages"].([]map[string]any)
	if _, isArray := msgs[0]["content"].([]any); isArray {
		t.Fatalf("cache disabled should leave message content as a plain string")
	}
}
