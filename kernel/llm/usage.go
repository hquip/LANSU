package llm

import (
	"xbai/config"
	"xbai/modelcatalog"
)

// CostBreakdown separates uncached input, cache read, cache write, and output
// costs in USD so cached prompt tokens are billed at their distinct rates.
type CostBreakdown struct {
	InputUSD      float64 `json:"input_usd"`
	OutputUSD     float64 `json:"output_usd"`
	CacheReadUSD  float64 `json:"cache_read_usd"`
	CacheWriteUSD float64 `json:"cache_write_usd"`
	TotalUSD      float64 `json:"total_usd"`
}

// CalculateUsageCost computes dollar cost from normalized token usage and
// route pricing. Unset cache read/write rates fall back to InputPerMillion so
// legacy configurations that specify only input/output rates stay exact.
func CalculateUsageCost(u TokenUsage, p config.Pricing) CostBreakdown {
	if p.Free {
		return CostBreakdown{}
	}
	perM := func(tokens int, rate float64) float64 {
		if tokens <= 0 || rate <= 0 {
			return 0
		}
		return float64(tokens) * rate / 1e6
	}
	readRate := p.CacheReadPerMillion
	if readRate <= 0 {
		readRate = p.InputPerMillion
	}
	writeRate := p.CacheWritePerMillion
	if writeRate <= 0 {
		writeRate = p.InputPerMillion
	}
	b := CostBreakdown{
		InputUSD:      perM(u.Input, p.InputPerMillion),
		OutputUSD:     perM(u.Output, p.OutputPerMillion),
		CacheReadUSD:  perM(u.CacheRead, readRate),
		CacheWriteUSD: perM(u.CacheWrite, writeRate),
	}
	b.TotalUSD = b.InputUSD + b.OutputUSD + b.CacheReadUSD + b.CacheWriteUSD
	return b
}

// PricingFromCatalog returns reference Pricing (including split cache read and
// cache write rates) from the offline model catalog when the model is known.
func PricingFromCatalog(provider, model string) (config.Pricing, bool) {
	info, ok := modelcatalog.Lookup(provider, model)
	if !ok {
		info, ok = modelcatalog.Resolve(model)
	}
	if !ok {
		return config.Pricing{}, false
	}
	return config.Pricing{
		InputPerMillion:      info.InputPrice,
		OutputPerMillion:     info.OutputPrice,
		CacheReadPerMillion:  info.CacheReadPrice,
		CacheWritePerMillion: info.CacheWritePrice,
	}, true
}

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
