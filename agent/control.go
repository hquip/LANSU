package agent

import (
	"context"
	"strings"
	"time"

	"xbai/config"
	"xbai/harness"
	"xbai/hook"
	"xbai/llm"
	"xbai/modelcatalog"
)

type sessionControlKey struct{}
type turnThinkingKey struct{}
type turnControlItemKey struct{}

// WithTurnControlItem marks the turn's prompt as the queued ControlItem id so
// its transcript checkpoint acknowledges the durable queue entry.
func WithTurnControlItem(ctx context.Context, id string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if id = strings.TrimSpace(id); id == "" {
		return ctx
	}
	return context.WithValue(ctx, turnControlItemKey{}, id)
}

// TurnControlItemFrom returns the queued ControlItem id attached to ctx, if any.
func TurnControlItemFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	id, _ := ctx.Value(turnControlItemKey{}).(string)
	return id
}

type auxFastModelKey struct{}

// AuxFastModel carries an optional fast/cheap auxiliary LLM provider + model
// used for shallow recon and settlement wrap-up turns under AdaptiveTurnPolicy.
type AuxFastModel struct {
	Provider llm.RequestProvider
	Model    string
}

// defaultNoiseReducerHooks builds a read/write split hook registry combining:
//  1. Oversized-output HTML/CSS/SVG noise reduction (AfterTool >= 8 KiB)
//  2. Deterministic micro-compaction of aged oversized tool outputs (BeforeModel)
func defaultNoiseReducerHooks() *hook.Hooks {
	reg := hook.NewExtensionRegistry()
	_ = reg.AddInterceptor(hook.NewToolResultNoiseReducer(hook.NoiseReducerOptions{
		MinBytes: 8192,
	}))
	_ = reg.AddInterceptor(hook.NewToolResultMicroCompactor(hook.MicroCompactOptions{
		KeepRecentTools:  12,
		MinCollapseBytes: 4096,
		StubHeadBytes:    280,
		Stride:           16,
		MinTotalChars:    48 * 1024,
	}))
	_ = reg.AddInterceptor(hook.NewReadOnlyToolResultDeduper(hook.ReadOnlyDedupOptions{
		MinBytes: 1024,
	}))
	return reg.BuildHooks()
}

// WithSessionControl attaches a ControlQueue to ctx so ChatAgent.Chat binds
// mid-run steering, queued follow-up turns, and abort onto the live session.
func WithSessionControl(ctx context.Context, ctrl *harness.ControlQueue) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if ctrl == nil {
		return ctx
	}
	return context.WithValue(ctx, sessionControlKey{}, ctrl)
}

// SessionControlFrom retrieves an attached ControlQueue from ctx, if any.
func SessionControlFrom(ctx context.Context) *harness.ControlQueue {
	if ctx == nil {
		return nil
	}
	ctrl, _ := ctx.Value(sessionControlKey{}).(*harness.ControlQueue)
	return ctrl
}

// WithTurnThinking attaches an optional per-turn thinking mode ("adaptive",
// "off", "low", "medium", "high") to ctx.
func WithTurnThinking(ctx context.Context, mode string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode == "" {
		return ctx
	}
	return context.WithValue(ctx, turnThinkingKey{}, mode)
}

// TurnThinkingFrom extracts any per-turn thinking mode from ctx.
func TurnThinkingFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	mode, _ := ctx.Value(turnThinkingKey{}).(string)
	return mode
}

// WithAuxFastModel attaches an optional auxiliary fast provider/model for
// adaptive recon and settlement wrap-up turns.
func WithAuxFastModel(ctx context.Context, prov llm.RequestProvider, model string) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	if prov == nil || strings.TrimSpace(model) == "" {
		return ctx
	}
	return context.WithValue(ctx, auxFastModelKey{}, AuxFastModel{
		Provider: prov,
		Model:    strings.TrimSpace(model),
	})
}

// AuxFastModelFrom extracts any configured auxiliary fast provider/model from ctx.
func AuxFastModelFrom(ctx context.Context) (AuxFastModel, bool) {
	if ctx == nil {
		return AuxFastModel{}, false
	}
	aux, ok := ctx.Value(auxFastModelKey{}).(AuxFastModel)
	if !ok || aux.Provider == nil || aux.Model == "" {
		return AuxFastModel{}, false
	}
	return aux, true
}

// EscalateAfterStepResolver, when wired by the host server, dynamically adjusts
// the System 1 -> System 2 step escalation threshold for an agent based on live
// metacognitive calibration (Brier score / overconfidence rate).
var EscalateAfterStepResolver func(agentKey string) int

// BuildTurnModelSelector constructs a per-turn SelectTurnModel hook from the
// primary model, an optional explicit thinking mode ("adaptive"|"off"|"low"|
// "medium"|"high"), and an optional auxiliary fast provider/model.
// When adaptiveByDefault is true (used by autonomous Workers) and an aux fast
// model is available, adaptive escalation runs automatically even if thinkingMode
// is empty.
func BuildTurnModelSelector(primaryModel, thinkingMode string, fast AuxFastModel, adaptiveByDefault bool) func(context.Context, harness.TurnModelRequest) harness.TurnModelDecision {
	return BuildTurnModelSelectorForAgent("", primaryModel, thinkingMode, fast, adaptiveByDefault)
}

// BuildTurnModelSelectorForAgent is BuildTurnModelSelector scoped to an explicit
// agentKey so metacognitive calibration can tighten System 1 -> System 2 routing.
func BuildTurnModelSelectorForAgent(agentKey, primaryModel, thinkingMode string, fast AuxFastModel, adaptiveByDefault bool) func(context.Context, harness.TurnModelRequest) harness.TurnModelDecision {
	mode := strings.ToLower(strings.TrimSpace(thinkingMode))
	primary := strings.TrimSpace(primaryModel)
	if strings.EqualFold(primary, "task-router") {
		primary = ""
	}
	hasFast := fast.Provider != nil && strings.TrimSpace(fast.Model) != ""

	switch mode {
	case "off", "disabled":
		return func(context.Context, harness.TurnModelRequest) harness.TurnModelDecision {
			return harness.TurnModelDecision{ThinkingType: "disabled", Reason: "thinking=off"}
		}
	case "low":
		return func(context.Context, harness.TurnModelRequest) harness.TurnModelDecision {
			return harness.TurnModelDecision{ThinkingType: "enabled", ReasoningEffort: "low", Reason: "thinking=low"}
		}
	case "medium":
		return func(context.Context, harness.TurnModelRequest) harness.TurnModelDecision {
			return harness.TurnModelDecision{ThinkingType: "enabled", ReasoningEffort: "medium", Reason: "thinking=medium"}
		}
	case "high":
		return func(context.Context, harness.TurnModelRequest) harness.TurnModelDecision {
			return harness.TurnModelDecision{ThinkingType: "enabled", ReasoningEffort: "high", Reason: "thinking=high"}
		}
	case "adaptive":
		// Fall through to adaptive policy below.
	default:
		if !adaptiveByDefault || !hasFast {
			return nil
		}
	}

	fastModel := strings.TrimSpace(fast.Model)
	if fastModel == "" {
		fastModel = primary
	}
	deepModel := primary
	// AdaptiveTurnPolicy requires non-empty DeepModel to trigger escalation;
	// use a sentinel when routed dynamically via task-router and strip it before
	// emitting the override so the active router profile picks the real model.
	const routerSentinel = "__primary_router__"
	if deepModel == "" {
		deepModel = routerSentinel
	}
	if fastModel == "" {
		fastModel = routerSentinel
	}
	escalateStep := 4
	if EscalateAfterStepResolver != nil {
		if custom := EscalateAfterStepResolver(agentKey); custom >= 1 && custom <= 12 {
			escalateStep = custom
		}
	}
	policy := llm.AdaptiveTurnPolicy{
		FastModel:          fastModel,
		DeepModel:          deepModel,
		EscalateAfterStep:  escalateStep,
		EscalateTokenFloor: 24000,
	}
	return func(callCtx context.Context, req harness.TurnModelRequest) harness.TurnModelDecision {
		res := policy.Decide(callCtx, llm.AdaptiveTurnInput{
			StepNo:          req.StepNo,
			EstimatedTokens: req.EstimatedTokens,
			ToolCalls:       req.ToolCalls,
			Settling:        req.Settling,
			RecentText:      req.RecentText,
		})
		if res.Override.Empty() {
			return harness.TurnModelDecision{}
		}
		modelName := res.Override.Model
		if modelName == routerSentinel {
			modelName = ""
		}
		dec := harness.TurnModelDecision{
			Model:           modelName,
			ThinkingType:    res.Override.ThinkingType,
			ReasoningEffort: res.Override.ReasoningEffort,
			Reason:          res.Reason,
		}
		if !res.Escalated && hasFast && fast.Model != primary {
			dec.RequestProvider = fast.Provider
		}
		return dec
	}
}

// defaultCacheWarmingConfig builds a prompt-cache keep-alive configuration from
// the offline model catalog when the model supports split cache read/write
// pricing where keeping the prefix warm during long waits (>4m) saves money.
func defaultCacheWarmingConfig(model string) *llm.CacheWarmerConfig {
	info, ok := modelcatalog.Resolve(strings.TrimSpace(model))
	if !ok || !info.Caching || info.CacheReadPrice <= 0 {
		return nil
	}
	writePrice := info.CacheWritePrice
	if writePrice <= 0 {
		writePrice = info.InputPrice
	}
	if writePrice <= info.CacheReadPrice {
		return nil
	}
	return &llm.CacheWarmerConfig{
		Pricing: config.Pricing{
			InputPerMillion:      info.InputPrice,
			OutputPerMillion:     info.OutputPrice,
			CacheReadPerMillion:  info.CacheReadPrice,
			CacheWritePerMillion: writePrice,
		},
		CacheTTL:         5 * time.Minute,
		WarmBeforeExpiry: 45 * time.Second,
		MinPrefixTokens:  4096,
		MaxWarms:         3,
	}
}
