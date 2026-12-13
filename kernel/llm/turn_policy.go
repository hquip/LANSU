package llm

import (
	"context"
	"strings"
)

// AdaptiveTurnPolicy controls automatic per-turn model & thinking escalation
// so routine recon/listing turns run on a fast/cheap model with low thinking
// overhead while complex reasoning or stalled turns escalate to a strong model
// with deeper thinking.
type AdaptiveTurnPolicy struct {
	FastModel          string
	FastThinkingType   string // default "disabled"
	FastEffort         string // default "low"
	DeepModel          string
	DeepThinkingType   string // default "enabled"
	DeepEffort         string // default "high"
	EscalateAfterStep  int    // escalate automatically once step >= EscalateAfterStep (default 4)
	EscalateTokenFloor int    // escalate when estimated context tokens >= floor (default 24000)
	// EscalationMarkers triggers early deep-model escalation when observed in
	// recent tool/assistant text (defaults to common complex security/debug cues).
	EscalationMarkers []string
}

// AdaptiveTurnInput supplies turn metadata for AdaptiveTurnPolicy.Decide.
type AdaptiveTurnInput struct {
	StepNo          int
	EstimatedTokens int
	ToolCalls       int
	Settling        bool
	RecentText      string
	ForceDeep       bool
}

// AdaptiveTurnResult is the policy's chosen per-turn override + human reason.
type AdaptiveTurnResult struct {
	Override  TurnOverride
	Escalated bool
	Reason    string
}

var defaultEscalationMarkers = []string{
	"sqlstate", "syntax error", "stack trace", "unauthorized", "forbidden",
	"jwt", "oauth", "deserializ", "ssti", "ssrf", "idor", "bypass",
	"race condition", "500 internal server error", "403 forbidden",
}

// Decide evaluates the policy for one turn. When neither FastModel nor
// DeepModel is configured, it returns an empty override (no-op).
func (p AdaptiveTurnPolicy) Decide(ctx context.Context, in AdaptiveTurnInput) AdaptiveTurnResult {
	fastModel := strings.TrimSpace(p.FastModel)
	deepModel := strings.TrimSpace(p.DeepModel)
	if fastModel == "" && deepModel == "" {
		return AdaptiveTurnResult{}
	}
	fastThink := strings.TrimSpace(p.FastThinkingType)
	if fastThink == "" {
		fastThink = "disabled"
	}
	fastEffort := strings.TrimSpace(p.FastEffort)
	if fastEffort == "" && !strings.EqualFold(fastThink, "disabled") {
		fastEffort = "low"
	}
	deepThink := strings.TrimSpace(p.DeepThinkingType)
	if deepThink == "" {
		deepThink = "enabled"
	}
	deepEffort := strings.TrimSpace(p.DeepEffort)
	if deepEffort == "" {
		deepEffort = "high"
	}
	afterStep := p.EscalateAfterStep
	if afterStep <= 0 {
		afterStep = 4
	}
	tokFloor := p.EscalateTokenFloor
	if tokFloor <= 0 {
		tokFloor = 24000
	}

	// Wrap-up/settlement turns drop back to fast model to save cost & latency.
	if in.Settling && fastModel != "" {
		return AdaptiveTurnResult{
			Override: TurnOverride{
				Model:           fastModel,
				ThinkingType:    fastThink,
				ReasoningEffort: fastEffort,
			},
			Escalated: false,
			Reason:    "settlement wrap-up on fast model",
		}
	}

	escalateReason := ""
	switch {
	case in.ForceDeep:
		escalateReason = "explicit deep escalation"
	case in.StepNo >= afterStep:
		escalateReason = "deep exploration phase"
	case in.EstimatedTokens >= tokFloor:
		escalateReason = "high context complexity"
	default:
		// Ignore escalation markers on step 1 when no tool has executed yet:
		// initial task briefs routinely name target concepts (e.g. "jwt",
		// "oauth", "idor", "bypass") and would falsely force deep escalation
		// before shallow recon even begins.
		if in.StepNo >= 2 || in.ToolCalls > 0 {
			low := strings.ToLower(in.RecentText)
			if low != "" {
				markers := p.EscalationMarkers
				if len(markers) == 0 {
					markers = defaultEscalationMarkers
				}
				for _, m := range markers {
					if m != "" && strings.Contains(low, strings.ToLower(m)) {
						escalateReason = "signal:" + m
						break
					}
				}
			}
		}
	}

	if escalateReason != "" && deepModel != "" {
		return AdaptiveTurnResult{
			Override: TurnOverride{
				Model:           deepModel,
				ThinkingType:    deepThink,
				ReasoningEffort: deepEffort,
			},
			Escalated: true,
			Reason:    escalateReason,
		}
	}
	if fastModel != "" {
		return AdaptiveTurnResult{
			Override: TurnOverride{
				Model:           fastModel,
				ThinkingType:    fastThink,
				ReasoningEffort: fastEffort,
			},
			Escalated: false,
			Reason:    "fast recon turn",
		}
	}
	return AdaptiveTurnResult{}
}
