package llm

import (
	"testing"

	"xbai/config"
)

func TestPrefixCachePinningAndCanonicalToolSort(t *testing.T) {
	// 1. Canonical tool sorting produces byte-stable order without mutating input.
	unsorted := []ToolSpec{
		{Name: "z_tool", Description: "z"},
		{Name: "a_tool", Description: "a"},
		{Name: "m_tool", Description: "m"},
	}
	sorted := canonicalToolSpecs(unsorted)
	if sorted[0].Name != "a_tool" || sorted[1].Name != "m_tool" || sorted[2].Name != "z_tool" {
		t.Fatalf("unexpected sorted order: %+v", sorted)
	}
	if unsorted[0].Name != "z_tool" {
		t.Fatalf("canonicalToolSpecs mutated caller slice")
	}

	// 2. Anthropic payload with explicit static/dynamic boundary preserves cache_control
	//    on the static prefix boundary and leaves dynamic tail uncached.
	cfg := config.LLMConfig{
		Model:       "claude-sonnet-4-5",
		PromptCache: true,
		MaxTokens:   1024,
	}
	msgs := []ChatMessage{
		{Role: "system", Content: "STATIC_ROLE_PREFIX"},
		{Role: "system", Content: "<available-deferred-tools>foo</available-deferred-tools>", CacheBoundary: true},
		{Role: "system", Content: "DYNAMIC_PER_INTENT_TAIL_i42"},
		{Role: "user", Content: "go"},
	}
	payload := anthropicPayload(cfg, msgs, sorted)
	sysBlocks, ok := payload["system"].([]map[string]any)
	if !ok || len(sysBlocks) != 3 {
		t.Fatalf("expected 3 system blocks, got %T len=%d", payload["system"], len(sysBlocks))
	}
	if _, marked := sysBlocks[0]["cache_control"]; marked {
		t.Fatalf("block 0 should not carry cache_control")
	}
	if _, marked := sysBlocks[1]["cache_control"]; !marked {
		t.Fatalf("static boundary block 1 must keep cache_control")
	}
	if _, marked := sysBlocks[2]["cache_control"]; marked {
		t.Fatalf("dynamic tail block 2 must NOT get cache_control when explicit boundary exists")
	}

	// 3. Tools last item gets cache_control.
	tools, ok := payload["tools"].([]map[string]any)
	if !ok || len(tools) != 3 {
		t.Fatalf("expected 3 wire tools, got %T", payload["tools"])
	}
	if _, marked := tools[2]["cache_control"]; !marked {
		t.Fatalf("last tool must carry cache_control")
	}

	// 4. When no explicit boundary exists on []map[string]any, fallback marks last block.
	plainPayload := map[string]any{
		"system": []map[string]any{
			{"type": "text", "text": "part1"},
			{"type": "text", "text": "part2"},
		},
	}
	applyAnthropicCacheControl(plainPayload)
	plainBlocks := plainPayload["system"].([]map[string]any)
	if _, marked := plainBlocks[1]["cache_control"]; !marked {
		t.Fatalf("expected fallback cache_control on last block when no explicit boundary set")
	}
}
