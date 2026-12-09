// Package modelcatalog provides a curated, offline catalog of model metadata:
// context window, output limit, prompt-caching and reasoning support, and
// reference USD prices per one million tokens. Runtime lookups are
// zero-network; the built-in data is fixed at build time. Prices are
// best-effort reference values for cost estimation, not billing, and can be
// overridden by loading an updated catalog (see LoadFile and ParseModelsDev).
package modelcatalog

import (
	"encoding/json"
	"os"
	"regexp"
	"strings"
)

// ModelInfo captures the runtime-relevant metadata for a single model.
type ModelInfo struct {
	ID              string  `json:"id"`
	Provider        string  `json:"provider,omitempty"`
	Name            string  `json:"name,omitempty"`
	ContextWindow   int     `json:"context_window"`
	MaxOutputTokens int     `json:"max_output_tokens,omitempty"`
	InputPrice      float64 `json:"input_price"`
	OutputPrice     float64 `json:"output_price"`
	CacheReadPrice  float64 `json:"cache_read_price,omitempty"`
	CacheWritePrice float64 `json:"cache_write_price,omitempty"`
	Reasoning       bool    `json:"reasoning,omitempty"`
	Caching         bool    `json:"caching,omitempty"`
	TextOnly        bool    `json:"text_only,omitempty"`
}

// SupportsVision reports whether this model accepts native image inputs.
func (m ModelInfo) SupportsVision() bool { return !m.TextOnly }

// CostUSD estimates the dollar cost of a request given token counts. When a
// cache price is unset it falls back to the input price for that family.
func (m ModelInfo) CostUSD(inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens int) float64 {
	perM := func(tok int, price float64) float64 { return float64(tok) / 1_000_000 * price }
	readPrice := m.CacheReadPrice
	if readPrice == 0 {
		readPrice = m.InputPrice
	}
	writePrice := m.CacheWritePrice
	if writePrice == 0 {
		writePrice = m.InputPrice
	}
	return perM(inputTokens, m.InputPrice) +
		perM(outputTokens, m.OutputPrice) +
		perM(cacheReadTokens, readPrice) +
		perM(cacheWriteTokens, writePrice)
}

// Catalog is an indexed set of ModelInfo entries.
type Catalog struct {
	models []ModelInfo
	index  map[string]int
}

// New builds a catalog from the given entries.
func New(models []ModelInfo) *Catalog {
	c := &Catalog{index: map[string]int{}}
	c.Merge(models)
	return c
}

// Merge inserts or overwrites entries by normalized id. Later entries win.
func (c *Catalog) Merge(models []ModelInfo) {
	if c.index == nil {
		c.index = map[string]int{}
	}
	for _, m := range models {
		key := normalizeID(m.ID)
		if key == "" {
			continue
		}
		if m.CacheReadPrice > 0 || m.CacheWritePrice > 0 {
			m.Caching = true
		}
		if i, ok := c.index[key]; ok {
			c.models[i] = m
			continue
		}
		c.index[key] = len(c.models)
		c.models = append(c.models, m)
	}
}

// All returns a copy of every entry.
func (c *Catalog) All() []ModelInfo { return append([]ModelInfo(nil), c.models...) }

// Lookup returns an entry by exact id, optionally scoped to a provider.
func (c *Catalog) Lookup(provider, id string) (ModelInfo, bool) {
	key := normalizeID(id)
	provider = strings.TrimSpace(provider)
	if i, ok := c.index[key]; ok {
		m := c.models[i]
		if provider == "" || strings.EqualFold(provider, m.Provider) || m.Provider == "" {
			return m, true
		}
	}
	if provider != "" {
		for _, m := range c.models {
			if normalizeID(m.ID) == key && strings.EqualFold(provider, m.Provider) {
				return m, true
			}
		}
	}
	return ModelInfo{}, false
}

var (
	dateSuffix = regexp.MustCompile(`-(?:\d{8}|\d{4}-\d{2}-\d{2}|latest|preview|exp)$`)
	bracketTag = regexp.MustCompile(`\[[^\]]*\]$`)
)

func normalizeID(id string) string {
	id = strings.ToLower(strings.TrimSpace(id))
	id = bracketTag.ReplaceAllString(id, "")
	return strings.TrimSpace(id)
}

func stripVariants(id string) string {
	for {
		next := dateSuffix.ReplaceAllString(id, "")
		if next == id {
			return id
		}
		id = next
	}
}

// Resolve finds the best entry for a free-form model string, handling
// provider/id prefixes, bracket tags, and trailing date/preview suffixes.
func (c *Catalog) Resolve(model string) (ModelInfo, bool) {
	q := normalizeID(model)
	if q == "" {
		return ModelInfo{}, false
	}
	if i, ok := c.index[q]; ok {
		return c.models[i], true
	}
	if idx := strings.LastIndex(q, "/"); idx >= 0 {
		q = q[idx+1:]
		if i, ok := c.index[q]; ok {
			return c.models[i], true
		}
	}
	base := stripVariants(q)
	if i, ok := c.index[base]; ok {
		return c.models[i], true
	}
	best := ModelInfo{}
	bestLen := 0
	found := false
	for _, m := range c.models {
		mid := normalizeID(m.ID)
		if strings.HasPrefix(base, mid) && len(mid) > bestLen {
			best, bestLen, found = m, len(mid), true
		}
	}
	return best, found
}

// LoadFile reads a JSON array of ModelInfo for overriding the built-in data.
func LoadFile(path string) ([]ModelInfo, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []ModelInfo
	if err := json.Unmarshal(b, &out); err != nil {
		return nil, err
	}
	return out, nil
}

// ParseModelsDev converts a models.dev api.json payload into ModelInfo. It is
// best-effort: unknown fields are ignored and missing prices default to zero.
func ParseModelsDev(data []byte) ([]ModelInfo, error) {
	var root map[string]struct {
		ID     string `json:"id"`
		Models map[string]struct {
			ID        string `json:"id"`
			Name      string `json:"name"`
			Reasoning bool   `json:"reasoning"`
			Limit     struct {
				Context int `json:"context"`
				Output  int `json:"output"`
			} `json:"limit"`
			Cost struct {
				Input      float64 `json:"input"`
				Output     float64 `json:"output"`
				CacheRead  float64 `json:"cache_read"`
				CacheWrite float64 `json:"cache_write"`
			} `json:"cost"`
		} `json:"models"`
	}
	if err := json.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	var out []ModelInfo
	for providerID, provider := range root {
		for modelID, m := range provider.Models {
			id := m.ID
			if id == "" {
				id = modelID
			}
			out = append(out, ModelInfo{
				ID:              id,
				Provider:        providerID,
				Name:            m.Name,
				ContextWindow:   m.Limit.Context,
				MaxOutputTokens: m.Limit.Output,
				InputPrice:      m.Cost.Input,
				OutputPrice:     m.Cost.Output,
				CacheReadPrice:  m.Cost.CacheRead,
				CacheWritePrice: m.Cost.CacheWrite,
				Reasoning:       m.Reasoning,
				Caching:         m.Cost.CacheRead > 0 || m.Cost.CacheWrite > 0,
			})
		}
	}
	return out, nil
}

var defaultCatalog = New(builtinModels)

// Default returns the process-wide built-in catalog.
func Default() *Catalog { return defaultCatalog }

// Resolve is a package-level convenience over Default.
func Resolve(model string) (ModelInfo, bool) { return defaultCatalog.Resolve(model) }

// Lookup is a package-level convenience over Default.
func Lookup(provider, id string) (ModelInfo, bool) { return defaultCatalog.Lookup(provider, id) }

// SupportsVision reports whether provider/model supports native image inputs.
// Known text-only catalog models and text-only model families return false;
// unknown custom models default to true so user-configured gateways are not
// unexpectedly blocked.
func SupportsVision(provider, model string) bool {
	if m, ok := defaultCatalog.Lookup(provider, model); ok {
		return m.SupportsVision()
	}
	if m, ok := defaultCatalog.Resolve(model); ok {
		return m.SupportsVision()
	}
	q := normalizeID(model)
	if idx := strings.LastIndex(q, "/"); idx >= 0 {
		q = q[idx+1:]
	}
	for _, prefix := range []string{
		"deepseek-chat", "deepseek-reasoner", "deepseek-coder", "deepseek-v3", "deepseek-r1",
		"o1-mini", "o3-mini", "codestral", "devstral", "qwen-coder", "qwen2.5-coder", "qwen3-coder",
	} {
		if strings.HasPrefix(q, prefix) {
			return false
		}
	}
	return true
}
