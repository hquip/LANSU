package session

import (
	"context"
	"strings"
)

// DeadEndPolicy controls automatic intra-session branch rewinding when an
// exploration branch repeatedly stalls (e.g. WAF 403 loops, zero new evidence,
// or repeated tool blocks).
type DeadEndPolicy struct {
	// MaxStalledTurns triggers an automatic SwitchBranch back to the last good
	// checkpoint once consecutive stalled turns reach this count (default 3).
	MaxStalledTurns int
	// StallMarkers identifies dead-end signals in a turn's text/tool output.
	StallMarkers []string
	// Label optionally labels the rewound branch node (default "auto-rewind").
	Label string
}

var defaultStallMarkers = []string{
	"403 forbidden",
	"blocked by waf",
	"access denied",
	"rate limit",
	"too many requests",
	"repeated identical tool call",
	"no new findings",
}

// DeadEndGuard tracks checkpoint leaf IDs and consecutive stalled turns on a
// Session so callers (workers/evaluators) can automatically rewind dead ends
// with a concise failure summary instead of poisoning subsequent context.
type DeadEndGuard struct {
	policy         DeadEndPolicy
	checkpointLeaf string
	stalledTurns   int
	softStalls     int
	rewinds        int
}

// NewDeadEndGuard constructs a DeadEndGuard bound to policy.
func NewDeadEndGuard(policy DeadEndPolicy) *DeadEndGuard {
	if policy.MaxStalledTurns <= 0 {
		policy.MaxStalledTurns = 3
	}
	if strings.TrimSpace(policy.Label) == "" {
		policy.Label = "auto-rewind"
	}
	return &DeadEndGuard{policy: policy}
}

// MarkGood records the session's current active leaf as a verified productive
// checkpoint and resets the consecutive stall counter.
func (g *DeadEndGuard) MarkGood(s *Session) string {
	if g == nil || s == nil {
		return ""
	}
	leaf := s.LeafID()
	g.checkpointLeaf = leaf
	g.stalledTurns = 0
	g.softStalls = 0
	return leaf
}

// Rewinds returns how many automatic branch rewinds have been performed.
func (g *DeadEndGuard) Rewinds() int {
	if g == nil {
		return 0
	}
	return g.rewinds
}

// ObserveTurn inspects a completed turn's output and evidence yield. When
// productive is true, it refreshes the checkpoint leaf. When stalled turns
// reach policy.MaxStalledTurns and a prior checkpoint exists, it automatically
// calls s.SwitchBranch(..., Summarize: true) and returns the switch result.
func (g *DeadEndGuard) ObserveTurn(ctx context.Context, s *Session, turnText string, productive bool) (*BranchSwitchResult, bool, error) {
	if g == nil || s == nil {
		return nil, false, nil
	}
	if productive {
		g.MarkGood(s)
		return nil, false, nil
	}
	// If no checkpoint was explicitly marked yet, anchor on the first turn leaf.
	if g.checkpointLeaf == "" {
		g.checkpointLeaf = s.LeafID()
	}
	if g.isStalled(turnText) {
		g.stalledTurns++
		g.softStalls = 0
	} else {
		// Unproductive non-error turns accumulate at half weight (2 consecutive
		// non-stalled unproductive turns count as 1 stalled turn).
		g.softStalls++
		if g.softStalls >= 2 {
			g.stalledTurns++
			g.softStalls = 0
		}
	}
	if g.stalledTurns < g.policy.MaxStalledTurns {
		return nil, false, nil
	}
	if g.checkpointLeaf == "" || g.checkpointLeaf == s.LeafID() {
		return nil, false, nil
	}
	res, err := s.SwitchBranch(ctx, g.checkpointLeaf, BranchOptions{
		Summarize: true,
		Label:     g.policy.Label,
	})
	if err != nil {
		return nil, false, err
	}
	g.stalledTurns = 0
	g.softStalls = 0
	g.rewinds++
	return &res, true, nil
}

func (g *DeadEndGuard) isStalled(text string) bool {
	low := strings.ToLower(strings.TrimSpace(text))
	if low == "" {
		return true
	}
	markers := g.policy.StallMarkers
	if len(markers) == 0 {
		markers = defaultStallMarkers
	}
	for _, m := range markers {
		if m != "" && strings.Contains(low, strings.ToLower(m)) {
			return true
		}
	}
	return false
}
