package llm

import "sort"

// cacheControlEphemeral is Anthropic's prompt-cache breakpoint marker. Marking a
// content block caches the whole prefix up to and including that block.
func cacheControlEphemeral() map[string]any {
	return map[string]any{"type": "ephemeral"}
}

// canonicalToolSpecs returns a name-sorted copy of tools so map/DB iteration
// order never shuffles wire tool declarations and invalidates KV prefix caches
// across Anthropic, OpenAI, and Gemini providers.
func canonicalToolSpecs(tools []ToolSpec) []ToolSpec {
	if len(tools) <= 1 {
		return tools
	}
	alreadySorted := true
	for i := 1; i < len(tools); i++ {
		if tools[i-1].Name > tools[i].Name {
			alreadySorted = false
			break
		}
	}
	if alreadySorted {
		return tools
	}
	out := append([]ToolSpec(nil), tools...)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].Name < out[j].Name
	})
	return out
}

// applyAnthropicCacheControl injects prompt-cache breakpoints into an Anthropic
// Messages payload in place. It marks the end of tools, of the static system
// prefix (respecting any explicit CacheBoundary already placed on a system
// block), and of the last message, so the large stable prefix is cached and
// only the newest increment is billed at full rate.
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
		if hasAnyCacheControl(sys) {
			return // preserve explicit DynamicBoundary static prefix breakpoint
		}
		markLastBlock(sys)
	case []map[string]any:
		if len(sys) == 0 {
			return
		}
		for _, blk := range sys {
			if _, ok := blk["cache_control"]; ok {
				return // preserve explicit DynamicBoundary static prefix breakpoint
			}
		}
		sys[len(sys)-1]["cache_control"] = cacheControlEphemeral()
	}
}

func hasAnyCacheControl(blocks []any) bool {
	for _, item := range blocks {
		if blk, ok := item.(map[string]any); ok {
			if _, marked := blk["cache_control"]; marked {
				return true
			}
		}
	}
	return false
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
