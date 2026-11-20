package llm

// cacheControlEphemeral is Anthropic's prompt-cache breakpoint marker. Marking a
// content block caches the whole prefix up to and including that block.
func cacheControlEphemeral() map[string]any {
	return map[string]any{"type": "ephemeral"}
}

// applyAnthropicCacheControl injects prompt-cache breakpoints into an Anthropic
// Messages payload in place. It marks the end of tools, of system, and of the
// last message, so the large stable prefix (tool definitions + system prompt +
// prior turns) is cached and only the newest increment is billed at full rate.
// Breakpoints below Anthropic's minimum cacheable length are ignored by the API,
// so this is always safe to call.
func applyAnthropicCacheControl(payload map[string]any) {
	if payload == nil {
		return
	}
	markLastTool(payload)
	markSystemPrompt(payload)
	markLastMessage(payload)
}

func markLastTool(payload map[string]any) {
	tools, ok := payload["tools"].([]map[string]any)
	if !ok || len(tools) == 0 {
		return
	}
	tools[len(tools)-1]["cache_control"] = cacheControlEphemeral()
}

func markSystemPrompt(payload map[string]any) {
	switch sys := payload["system"].(type) {
	case string:
		if sys == "" {
			return
		}
		payload["system"] = []any{map[string]any{
			"type": "text", "text": sys, "cache_control": cacheControlEphemeral(),
		}}
	case []any:
		markLastBlock(sys)
	}
}

func markLastMessage(payload map[string]any) {
	messages, ok := payload["messages"].([]map[string]any)
	if !ok || len(messages) == 0 {
		return
	}
	last := messages[len(messages)-1]
	switch content := last["content"].(type) {
	case string:
		if content == "" {
			return
		}
		last["content"] = []any{map[string]any{
			"type": "text", "text": content, "cache_control": cacheControlEphemeral(),
		}}
	case []any:
		markLastBlock(content)
	}
}

func markLastBlock(blocks []any) {
	if len(blocks) == 0 {
		return
	}
	if block, ok := blocks[len(blocks)-1].(map[string]any); ok {
		block["cache_control"] = cacheControlEphemeral()
	}
}
