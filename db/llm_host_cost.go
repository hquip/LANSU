package db

import (
	"context"
	"strings"
	"time"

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

// LLMHostCostSummary aggregates served LLM token usage and split USD costs
// grouped by host, profile, model, format, and pricing table version.
type LLMHostCostSummary struct {
	Host           string    `json:"host"`
	ProfileID      int64     `json:"profile_id"`
	ProfileName    string    `json:"profile_name"`
	Model          string    `json:"model"`
	Format         string    `json:"format"`
	PricingVersion string    `json:"pricing_version"`
	Calls          int64     `json:"calls"`
	FallbackCalls  int64     `json:"fallback_calls"`
	EstimatedCalls int64     `json:"estimated_calls"`
	InputTokens    int64     `json:"input_tokens"`
	OutputTokens   int64     `json:"output_tokens"`
	CacheRead      int64     `json:"cache_read"`
	CacheWrite     int64     `json:"cache_write"`
	InputUSD       float64   `json:"input_usd"`
	OutputUSD      float64   `json:"output_usd"`
	CacheReadUSD   float64   `json:"cache_read_usd"`
	CacheWriteUSD  float64   `json:"cache_write_usd"`
	TotalUSD       float64   `json:"total_usd"`
	LastServedAt   time.Time `json:"last_served_at"`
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

// SummarizeLLMHostCosts returns aggregated per-host/profile/model cost totals
// since cutoff (optional zero time includes all rows; optional host filters one host).
func (d *DB) SummarizeLLMHostCosts(ctx context.Context, since time.Time, host string) ([]LLMHostCostSummary, error) {
	host = strings.TrimSpace(host)
	rows, err := d.QueryContext(ctx, `
SELECT host, profile_id, profile_name, model, format, pricing_version,
       COUNT(*) AS calls,
       SUM(CASE WHEN used_fallback THEN 1 ELSE 0 END) AS fallback_calls,
       SUM(CASE WHEN usage_missing THEN 1 ELSE 0 END) AS estimated_calls,
       COALESCE(SUM(input_tokens), 0),
       COALESCE(SUM(output_tokens), 0),
       COALESCE(SUM(cache_read), 0),
       COALESCE(SUM(cache_write), 0),
       COALESCE(SUM(input_usd), 0),
       COALESCE(SUM(output_usd), 0),
       COALESCE(SUM(cache_read_usd), 0),
       COALESCE(SUM(cache_write_usd), 0),
       COALESCE(SUM(total_usd), 0) AS sum_total_usd,
       MAX(served_at)
  FROM llm_host_cost_ledger
 WHERE ($1::timestamptz IS NULL OR served_at >= $1)
   AND ($2 = '' OR host = $2)
 GROUP BY host, profile_id, profile_name, model, format, pricing_version
 ORDER BY sum_total_usd DESC, calls DESC`,
		nullableTime(since), host)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LLMHostCostSummary{}
	for rows.Next() {
		var s LLMHostCostSummary
		if err := rows.Scan(
			&s.Host, &s.ProfileID, &s.ProfileName, &s.Model, &s.Format, &s.PricingVersion,
			&s.Calls, &s.FallbackCalls, &s.EstimatedCalls,
			&s.InputTokens, &s.OutputTokens, &s.CacheRead, &s.CacheWrite,
			&s.InputUSD, &s.OutputUSD, &s.CacheReadUSD, &s.CacheWriteUSD, &s.TotalUSD,
			&s.LastServedAt,
		); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func nullableTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t.UTC()
}

// PruneLLMHostCosts removes up to limit rows older than cutoff so the ledger
// shares the same bounded retention policy as llm_records.
func (d *DB) PruneLLMHostCosts(ctx context.Context, cutoff time.Time, limit int) (int64, error) {
	if limit <= 0 {
		limit = 500
	}
	res, err := d.ExecContext(ctx, `
DELETE FROM llm_host_cost_ledger
 WHERE id IN (
     SELECT id FROM llm_host_cost_ledger
      WHERE served_at < $1
      ORDER BY served_at ASC
      LIMIT $2
 )`, cutoff.UTC(), limit)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
}
