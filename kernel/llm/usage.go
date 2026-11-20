package llm

// TokenUsage is a provider-neutral view of token consumption. Raw provider
// usage maps use different field names (Anthropic, OpenAI, Gemini);
// NormalizeUsage collapses them into this shape so callers (compaction
// budgeting, cost display) share one vocabulary.
type TokenUsage struct {
	Input      int `json:"input"`       // fresh, uncached input tokens
	Output     int `json:"output"`      // generated tokens
	CacheRead  int `json:"cache_read"`  // input tokens served from cache
	CacheWrite int `json:"cache_write"` // input tokens written to cache (Anthropic)
	Total      int `json:"total"`       // all tokens (input families + output)
}

// TotalInput returns every input token regardless of cache state.
func (u TokenUsage) TotalInput() int { return u.Input + u.CacheRead + u.CacheWrite }

// CacheHitRatio reports the share of input tokens served from cache, in 0..1.
func (u TokenUsage) CacheHitRatio() float64 {
	in := u.TotalInput()
	if in == 0 {
		return 0
	}
	return float64(u.CacheRead) / float64(in)
}

// Add accumulates another usage sample.
func (u TokenUsage) Add(o TokenUsage) TokenUsage {
	return TokenUsage{
		Input:      u.Input + o.Input,
		Output:     u.Output + o.Output,
		CacheRead:  u.CacheRead + o.CacheRead,
		CacheWrite: u.CacheWrite + o.CacheWrite,
		Total:      u.Total + o.Total,
	}
}

// NormalizeUsage maps a raw provider usage payload into TokenUsage. It detects
// the provider by field names and is safe on nil or partial maps.
func NormalizeUsage(raw map[string]any) TokenUsage {
	var u TokenUsage
	if len(raw) == 0 {
		return u
	}
	switch {
	case hasAnyKey(raw, "input_tokens_details", "output_tokens_details"):
		prompt := usageInt(raw, "input_tokens")
		u.CacheRead = nestedInt(raw, "input_tokens_details", "cached_tokens")
		u.Input = max(0, prompt-u.CacheRead)
		u.Output = usageInt(raw, "output_tokens")
		u.Total = usageInt(raw, "total_tokens")
		if u.Total == 0 {
			u.Total = u.TotalInput() + u.Output
		}
	case hasAnyKey(raw, "input_tokens", "cache_creation_input_tokens", "cache_read_input_tokens"):
		// Anthropic: input_tokens excludes cached and created counts.
		u.Input = usageInt(raw, "input_tokens")
		u.Output = usageInt(raw, "output_tokens")
		u.CacheRead = usageInt(raw, "cache_read_input_tokens")
		u.CacheWrite = usageInt(raw, "cache_creation_input_tokens")
		u.Total = u.TotalInput() + u.Output
	case hasAnyKey(raw, "prompt_tokens", "completion_tokens", "total_tokens"):
		// OpenAI: prompt_tokens is the whole input including cached tokens.
		cached := nestedInt(raw, "prompt_tokens_details", "cached_tokens")
		prompt := usageInt(raw, "prompt_tokens")
		u.CacheRead = cached
		u.Input = prompt - cached
		if u.Input < 0 {
			u.Input = 0
		}
		u.Output = usageInt(raw, "completion_tokens")
		u.Total = usageInt(raw, "total_tokens")
		if u.Total == 0 {
			u.Total = u.TotalInput() + u.Output
		}
	case hasAnyKey(raw, "promptTokenCount", "candidatesTokenCount", "totalTokenCount"):
		// Gemini: promptTokenCount is the whole input including cached content.
		cached := usageInt(raw, "cachedContentTokenCount")
		prompt := usageInt(raw, "promptTokenCount")
		u.CacheRead = cached
		u.Input = prompt - cached
		if u.Input < 0 {
			u.Input = 0
		}
		u.Output = usageInt(raw, "candidatesTokenCount") + usageInt(raw, "thoughtsTokenCount")
		u.Total = usageInt(raw, "totalTokenCount")
		if u.Total == 0 {
			u.Total = u.TotalInput() + u.Output
		}
	}
	return u
}

func hasAnyKey(m map[string]any, keys ...string) bool {
	for _, k := range keys {
		if _, ok := m[k]; ok {
			return true
		}
	}
	return false
}

func usageInt(m map[string]any, key string) int {
	if m == nil {
		return 0
	}
	return asInt(m[key])
}

func nestedInt(m map[string]any, outer, inner string) int {
	if m == nil {
		return 0
	}
	sub, ok := m[outer].(map[string]any)
	if !ok {
		return 0
	}
	return asInt(sub[inner])
}

func asInt(v any) int {
	switch n := v.(type) {
	case int:
		return n
	case int32:
		return int(n)
	case int64:
		return int(n)
	case float32:
		return int(n)
	case float64:
		return int(n)
	default:
		return 0
	}
}
