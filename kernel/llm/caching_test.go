package llm

import "testing"

func TestApplyAnthropicCacheControlString(t *testing.T) {
	payload := map[string]any{
		"system":   "you are helpful",
		"tools":    []map[string]any{{"name": "a"}, {"name": "b"}},
		"messages": []map[string]any{{"role": "user", "content": "hi"}},
	}
	applyAnthropicCacheControl(payload)

	sys, ok := payload["system"].([]any)
	if !ok || len(sys) != 1 {
		t.Fatalf("system not converted to array: %#v", payload["system"])
	}
	if _, ok := sys[0].(map[string]any)["cache_control"]; !ok {
		t.Fatalf("system block missing cache_control")
	}

	tools := payload["tools"].([]map[string]any)
	if _, ok := tools[len(tools)-1]["cache_control"]; !ok {
		t.Fatalf("last tool missing cache_control")
	}
	if _, ok := tools[0]["cache_control"]; ok {
		t.Fatalf("first tool should not be marked")
	}

	msgs := payload["messages"].([]map[string]any)
	content, ok := msgs[0]["content"].([]any)
	if !ok || len(content) != 1 {
		t.Fatalf("message content not converted: %#v", msgs[0]["content"])
	}
	if _, ok := content[0].(map[string]any)["cache_control"]; !ok {
		t.Fatalf("message block missing cache_control")
	}
}

func TestApplyAnthropicCacheControlBlocks(t *testing.T) {
	payload := map[string]any{
		"messages": []map[string]any{
			{"role": "assistant", "content": []any{
				map[string]any{"type": "text", "text": "one"},
				map[string]any{"type": "text", "text": "two"},
			}},
		},
	}
	applyAnthropicCacheControl(payload)
	content := payload["messages"].([]map[string]any)[0]["content"].([]any)
	if _, ok := content[1].(map[string]any)["cache_control"]; !ok {
		t.Fatalf("last block should be marked")
	}
	if _, ok := content[0].(map[string]any)["cache_control"]; ok {
		t.Fatalf("first block should not be marked")
	}
}

func TestApplyAnthropicCacheControlNilSafe(t *testing.T) {
	applyAnthropicCacheControl(nil)
	applyAnthropicCacheControl(map[string]any{})
}
