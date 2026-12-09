package db

import (
	"context"

	"xbai/llm"
)

// LLMHostCost contains accounting metadata only, not request or response content.
type LLMHostCost struct {
	Host           string
	ProfileID      int64
	ProfileName    string
	Model          string
	Format         string
	PricingVersion string
	UsedFallback   bool
	UsageMissing   bool
	Usage          llm.TokenUsage
	Cost           llm.CostBreakdown
}

func (d *DB) InsertLLMHostCost(ctx context.Context, r LLMHostCost) error {
	_, err := d.ExecContext(ctx, `
INSERT INTO llm_host_cost_ledger(
    host, profile_id, profile_name, model, format, pricing_version, used_fallback, usage_missing,
    input_tokens, output_tokens, cache_read, cache_write,
    input_usd, output_usd, cache_read_usd, cache_write_usd, total_usd
)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17)`,
		r.Host, r.ProfileID, r.ProfileName, r.Model, r.Format, r.PricingVersion, r.UsedFallback, r.UsageMissing,
		r.Usage.Input, r.Usage.Output, r.Usage.CacheRead, r.Usage.CacheWrite,
		r.Cost.InputUSD, r.Cost.OutputUSD, r.Cost.CacheReadUSD, r.Cost.CacheWriteUSD, r.Cost.TotalUSD)
	return err
}
