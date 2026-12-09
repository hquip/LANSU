package llm

import (
	"context"
	"strings"

	"xbai/config"
)

// TurnOverride specifies per-turn dynamic model and thinking overrides that
// take effect on the next model call without mutating shared provider configs.
// Any change automatically triggers MigrateMessages for tool ID normalization,
// foreign thinking signature stripping, and vision image downgrade.
type TurnOverride struct {
	RequestProvider RequestProvider   `json:"-"`
	TargetConfig    *config.LLMConfig `json:"-"`
	Model           string            `json:"model,omitempty"`
	ThinkingType    string            `json:"thinking_type,omitempty"`
	ReasoningEffort string            `json:"reasoning_effort,omitempty"`
	DisableVision   *bool             `json:"disable_vision,omitempty"`
}

// Empty reports whether no override fields are set.
func (o TurnOverride) Empty() bool {
	return o.RequestProvider == nil &&
		o.TargetConfig == nil &&
		strings.TrimSpace(o.Model) == "" &&
		strings.TrimSpace(o.ThinkingType) == "" &&
		strings.TrimSpace(o.ReasoningEffort) == "" &&
		o.DisableVision == nil
}

type turnOverrideKey struct{}

// WithTurnOverride attaches a per-turn model/thinking override to ctx.
func WithTurnOverride(ctx context.Context, ov TurnOverride) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if ov.Empty() {
		return ctx
	}
	return context.WithValue(ctx, turnOverrideKey{}, ov)
}

// TurnOverrideFrom extracts any per-turn model/thinking override from ctx.
func TurnOverrideFrom(ctx context.Context) TurnOverride {
	if ctx == nil {
		return TurnOverride{}
	}
	ov, _ := ctx.Value(turnOverrideKey{}).(TurnOverride)
	return ov
}

// ApplyTurnOverride returns a copy of cfg with non-empty fields from ov applied.
func ApplyTurnOverride(cfg config.LLMConfig, ov TurnOverride) config.LLMConfig {
	if ov.Empty() {
		return cfg
	}
	if m := strings.TrimSpace(ov.Model); m != "" {
		cfg.Model = m
	}
	if th := strings.TrimSpace(ov.ThinkingType); th != "" {
		cfg.ThinkingType = th
	}
	if eff := strings.TrimSpace(ov.ReasoningEffort); eff != "" {
		cfg.ReasoningEffort = eff
	}
	if ov.DisableVision != nil {
		cfg.DisableVision = *ov.DisableVision
	}
	return cfg
}
