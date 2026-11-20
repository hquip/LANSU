// Package policy classifies tool side effects and decides whether a tool call
// may execute. Unknown effects are deliberately treated as the highest risk.
package permission

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"
)

// Effect describes an externally observable class of side effect.
type Effect string

const (
	EffectRead        Effect = "read"
	EffectWrite       Effect = "write"
	EffectExec        Effect = "exec"
	EffectNetwork     Effect = "network"
	EffectGitRemote   Effect = "git_remote"
	EffectDestructive Effect = "destructive"
	EffectUnknown     Effect = "unknown"
)

var effectOrder = []Effect{
	EffectRead,
	EffectWrite,
	EffectExec,
	EffectNetwork,
	EffectGitRemote,
	EffectDestructive,
	EffectUnknown,
}

// Effects is a normalized set of effect classes. Call Normalize before making
// policy decisions about values received from extensions.
type Effects []Effect

func (e Effects) Contains(want Effect) bool {
	for _, got := range e {
		if got == want {
			return true
		}
	}
	return false
}

// Normalize removes duplicates and invalid values. An empty or invalid set is
// converted to EffectUnknown so missing metadata cannot silently gain access.
func (e Effects) Normalize() Effects {
	seen := make(map[Effect]bool, len(e))
	for _, effect := range e {
		if validEffect(effect) {
			seen[effect] = true
		} else {
			seen[EffectUnknown] = true
		}
	}
	if len(seen) == 0 {
		seen[EffectUnknown] = true
	}
	out := make(Effects, 0, len(seen))
	for _, effect := range effectOrder {
		if seen[effect] {
			out = append(out, effect)
		}
	}
	return out
}

func (e Effects) String() string {
	normalized := e.Normalize()
	parts := make([]string, 0, len(normalized))
	for _, effect := range normalized {
		parts = append(parts, string(effect))
	}
	return strings.Join(parts, ",")
}

func validEffect(effect Effect) bool {
	switch effect {
	case EffectRead, EffectWrite, EffectExec, EffectNetwork, EffectGitRemote, EffectDestructive, EffectUnknown:
		return true
	default:
		return false
	}
}

// Risk is a coarse severity derived from Effects. A tool may provide a higher
// explicit risk, but callers should never lower the assessed value.
type Risk string

const (
	RiskLow      Risk = "low"
	RiskMedium   Risk = "medium"
	RiskHigh     Risk = "high"
	RiskCritical Risk = "critical"
	RiskUnknown  Risk = "unknown"
)

func AssessRisk(effects Effects) Risk {
	effects = effects.Normalize()
	switch {
	case effects.Contains(EffectUnknown):
		return RiskUnknown
	case effects.Contains(EffectDestructive):
		return RiskCritical
	case effects.Contains(EffectExec) || effects.Contains(EffectGitRemote):
		return RiskHigh
	case effects.Contains(EffectWrite) || effects.Contains(EffectNetwork):
		return RiskMedium
	default:
		return RiskLow
	}
}

// MaxRisk returns the more conservative of two risk values.
func MaxRisk(a, b Risk) Risk {
	if riskRank(a) >= riskRank(b) {
		return normalizeRisk(a)
	}
	return normalizeRisk(b)
}

func normalizeRisk(risk Risk) Risk {
	switch risk {
	case RiskLow, RiskMedium, RiskHigh, RiskCritical, RiskUnknown:
		return risk
	default:
		return RiskUnknown
	}
}

func riskRank(risk Risk) int {
	switch normalizeRisk(risk) {
	case RiskLow:
		return 1
	case RiskMedium:
		return 2
	case RiskHigh:
		return 3
	case RiskCritical:
		return 4
	default:
		return 5
	}
}

// Mode controls the built-in approval behavior.
type Mode string

const (
	ModeAsk      Mode = "ask"
	ModeAuto     Mode = "auto"
	ModeReadonly Mode = "readonly"
)

func ParseMode(raw string) (Mode, error) {
	switch mode := Mode(strings.ToLower(strings.TrimSpace(raw))); mode {
	case ModeAsk, ModeAuto, ModeReadonly:
		return mode, nil
	default:
		return "", fmt.Errorf("invalid approval mode %q (want ask, auto, or readonly)", raw)
	}
}

// ApprovalRequest is the complete policy input for one proposed tool call.
// Args is retained verbatim for terminal display and audit recording.
type ApprovalRequest struct {
	Tool    string  `json:"tool"`
	Args    string  `json:"args,omitempty"`
	Effects Effects `json:"effects"`
	Risk    Risk    `json:"risk"`
}

func (r ApprovalRequest) Normalize() ApprovalRequest {
	r.Tool = strings.TrimSpace(r.Tool)
	r.Effects = r.Effects.Normalize()
	r.Risk = MaxRisk(r.Risk, AssessRisk(r.Effects))
	return r
}

// Decision is returned by an Approver and is suitable for audit output.
type Decision struct {
	Allowed   bool    `json:"allowed"`
	Reason    string  `json:"reason,omitempty"`
	Arguments *string `json:"arguments,omitempty"`
}

// Approver decides whether one proposed tool call may execute.
type Approver interface {
	Approve(context.Context, ApprovalRequest) (Decision, error)
}

// ApproverFunc adapts a function to Approver.
type ApproverFunc func(context.Context, ApprovalRequest) (Decision, error)

func (f ApproverFunc) Approve(ctx context.Context, req ApprovalRequest) (Decision, error) {
	if f == nil {
		return Decision{Allowed: false, Reason: "approval callback is nil"}, nil
	}
	return f(ctx, req)
}

// ErrDenied is useful to callers that choose to turn a denied Decision into an
// error. The agent loop reports denials to the model as blocked tool results.
var ErrDenied = errors.New("tool call denied by policy")

// IsReadOnly reports whether effects contain only observational reads. Network
// reads are allowed in readonly mode because they do not mutate the workspace;
// callers that require an offline profile should additionally deny Network.
func IsReadOnly(effects Effects) bool {
	effects = effects.Normalize()
	if len(effects) == 0 || effects.Contains(EffectUnknown) {
		return false
	}
	for _, effect := range effects {
		if effect != EffectRead && effect != EffectNetwork {
			return false
		}
	}
	return effects.Contains(EffectRead)
}

// SortedEffectNames provides deterministic output for UIs and audit logs.
func SortedEffectNames(effects Effects) []string {
	var names []string
	for _, effect := range effects.Normalize() {
		names = append(names, string(effect))
	}
	sort.Strings(names)
	return names
}
