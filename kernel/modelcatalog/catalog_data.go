package modelcatalog

// builtinModels is a curated snapshot of common models. Prices are reference
// values in USD per one million tokens and may drift over time; refresh them by
// loading an updated catalog with LoadFile or ParseModelsDev and Merge.
var builtinModels = []ModelInfo{
	// Anthropic
	{ID: "claude-opus-4-1", Provider: "anthropic", Name: "Claude Opus 4.1", ContextWindow: 200000, MaxOutputTokens: 32000, InputPrice: 15, OutputPrice: 75, CacheReadPrice: 1.5, CacheWritePrice: 18.75, Reasoning: true, Caching: true},
	{ID: "claude-opus-4", Provider: "anthropic", Name: "Claude Opus 4", ContextWindow: 200000, MaxOutputTokens: 32000, InputPrice: 15, OutputPrice: 75, CacheReadPrice: 1.5, CacheWritePrice: 18.75, Reasoning: true, Caching: true},
	{ID: "claude-sonnet-4-5", Provider: "anthropic", Name: "Claude Sonnet 4.5", ContextWindow: 200000, MaxOutputTokens: 64000, InputPrice: 3, OutputPrice: 15, CacheReadPrice: 0.3, CacheWritePrice: 3.75, Reasoning: true, Caching: true},
	{ID: "claude-sonnet-4", Provider: "anthropic", Name: "Claude Sonnet 4", ContextWindow: 200000, MaxOutputTokens: 64000, InputPrice: 3, OutputPrice: 15, CacheReadPrice: 0.3, CacheWritePrice: 3.75, Reasoning: true, Caching: true},
	{ID: "claude-3-7-sonnet", Provider: "anthropic", Name: "Claude 3.7 Sonnet", ContextWindow: 200000, MaxOutputTokens: 64000, InputPrice: 3, OutputPrice: 15, CacheReadPrice: 0.3, CacheWritePrice: 3.75, Reasoning: true, Caching: true},
	{ID: "claude-3-5-sonnet", Provider: "anthropic", Name: "Claude 3.5 Sonnet", ContextWindow: 200000, MaxOutputTokens: 8192, InputPrice: 3, OutputPrice: 15, CacheReadPrice: 0.3, CacheWritePrice: 3.75, Caching: true},
	{ID: "claude-3-5-haiku", Provider: "anthropic", Name: "Claude 3.5 Haiku", ContextWindow: 200000, MaxOutputTokens: 8192, InputPrice: 0.8, OutputPrice: 4, CacheReadPrice: 0.08, CacheWritePrice: 1, Caching: true},
	{ID: "claude-3-haiku", Provider: "anthropic", Name: "Claude 3 Haiku", ContextWindow: 200000, MaxOutputTokens: 4096, InputPrice: 0.25, OutputPrice: 1.25, Caching: true},

	// OpenAI
	{ID: "gpt-4o", Provider: "openai", Name: "GPT-4o", ContextWindow: 128000, MaxOutputTokens: 16384, InputPrice: 2.5, OutputPrice: 10, CacheReadPrice: 1.25, Caching: true},
	{ID: "gpt-4o-mini", Provider: "openai", Name: "GPT-4o mini", ContextWindow: 128000, MaxOutputTokens: 16384, InputPrice: 0.15, OutputPrice: 0.6, CacheReadPrice: 0.075, Caching: true},
	{ID: "gpt-4.1", Provider: "openai", Name: "GPT-4.1", ContextWindow: 1047576, MaxOutputTokens: 32768, InputPrice: 2, OutputPrice: 8, CacheReadPrice: 0.5, Caching: true},
	{ID: "gpt-4.1-mini", Provider: "openai", Name: "GPT-4.1 mini", ContextWindow: 1047576, MaxOutputTokens: 32768, InputPrice: 0.4, OutputPrice: 1.6, CacheReadPrice: 0.1, Caching: true},
	{ID: "gpt-4.1-nano", Provider: "openai", Name: "GPT-4.1 nano", ContextWindow: 1047576, MaxOutputTokens: 32768, InputPrice: 0.1, OutputPrice: 0.4, CacheReadPrice: 0.025, Caching: true},
	{ID: "o3", Provider: "openai", Name: "OpenAI o3", ContextWindow: 200000, MaxOutputTokens: 100000, InputPrice: 2, OutputPrice: 8, CacheReadPrice: 0.5, Reasoning: true, Caching: true},
	{ID: "o4-mini", Provider: "openai", Name: "OpenAI o4-mini", ContextWindow: 200000, MaxOutputTokens: 100000, InputPrice: 1.1, OutputPrice: 4.4, CacheReadPrice: 0.275, Reasoning: true, Caching: true},

	// Google
	{ID: "gemini-2.5-pro", Provider: "google", Name: "Gemini 2.5 Pro", ContextWindow: 1048576, MaxOutputTokens: 65536, InputPrice: 1.25, OutputPrice: 10, Reasoning: true, Caching: true},
	{ID: "gemini-2.5-flash", Provider: "google", Name: "Gemini 2.5 Flash", ContextWindow: 1048576, MaxOutputTokens: 65536, InputPrice: 0.3, OutputPrice: 2.5, Reasoning: true, Caching: true},
	{ID: "gemini-2.0-flash", Provider: "google", Name: "Gemini 2.0 Flash", ContextWindow: 1048576, MaxOutputTokens: 8192, InputPrice: 0.1, OutputPrice: 0.4, Caching: true},
	{ID: "gemini-1.5-pro", Provider: "google", Name: "Gemini 1.5 Pro", ContextWindow: 2097152, MaxOutputTokens: 8192, InputPrice: 1.25, OutputPrice: 5, Caching: true},
	{ID: "gemini-1.5-flash", Provider: "google", Name: "Gemini 1.5 Flash", ContextWindow: 1048576, MaxOutputTokens: 8192, InputPrice: 0.075, OutputPrice: 0.3, Caching: true},

	// DeepSeek
	{ID: "deepseek-chat", Provider: "deepseek", Name: "DeepSeek V3", ContextWindow: 65536, MaxOutputTokens: 8192, InputPrice: 0.27, OutputPrice: 1.1, CacheReadPrice: 0.07, Caching: true, TextOnly: true},
	{ID: "deepseek-reasoner", Provider: "deepseek", Name: "DeepSeek R1", ContextWindow: 65536, MaxOutputTokens: 8192, InputPrice: 0.55, OutputPrice: 2.19, CacheReadPrice: 0.14, Reasoning: true, Caching: true, TextOnly: true},

	// Moonshot / Kimi
	{ID: "kimi-k2", Provider: "moonshotai", Name: "Kimi K2", ContextWindow: 200000, MaxOutputTokens: 8192, InputPrice: 0.6, OutputPrice: 2.5, Caching: true, TextOnly: true},
	{ID: "moonshot-v1-128k", Provider: "moonshotai", Name: "Moonshot v1 128k", ContextWindow: 128000, MaxOutputTokens: 8192, InputPrice: 2, OutputPrice: 5, TextOnly: true},

	// xAI
	{ID: "grok-4", Provider: "xai", Name: "Grok 4", ContextWindow: 256000, MaxOutputTokens: 16384, InputPrice: 3, OutputPrice: 15, Caching: true},
	{ID: "grok-3", Provider: "xai", Name: "Grok 3", ContextWindow: 131072, MaxOutputTokens: 16384, InputPrice: 3, OutputPrice: 15, TextOnly: true},

	// MiniMax / Qwen
	{ID: "minimax-m1", Provider: "minimax", Name: "MiniMax M1", ContextWindow: 1000000, MaxOutputTokens: 40000, InputPrice: 0.4, OutputPrice: 2.2, Reasoning: true, TextOnly: true},
	{ID: "qwen-max", Provider: "qwen", Name: "Qwen Max", ContextWindow: 32768, MaxOutputTokens: 8192, InputPrice: 1.6, OutputPrice: 6.4},
}
