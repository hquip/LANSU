package server

import (
	"strings"
	"sync"
	"time"
)

const (
	llmOutageTripThreshold = 5
	llmOutageHalfOpenWait  = 10 * time.Second
)

var llmOutageBackoffLadder = []time.Duration{
	1 * time.Minute,
	2 * time.Minute,
	5 * time.Minute,
	10 * time.Minute,
	15 * time.Minute,
}

// llmOutageGuard tracks consecutive upstream LLM infrastructure failures
// (HTTP 404/502/503/504, gateway unavailable, stream timeout) across tasks and
// opens an exponential-backoff cooldown circuit once llmOutageTripThreshold
// consecutive failures occur with zero successes in between.
//
// While open, planners, workers, and scheduled auto-evolution skip pointless
// calls instead of burning open intents into blocked(llm_infra_error). When
// cooldown expires, a single half-open probe is allowed through; a success
// resets the circuit immediately, while another failure steps up the cooldown
// (1m -> 2m -> 5m -> 10m -> 15m). Any manual LLM config update calls Reset().
type llmOutageGuard struct {
	mu            sync.Mutex
	nowFn         func() time.Time
	consecutive   int
	tripped       bool
	backoffStep   int
	cooldownUntil time.Time
	probeInFlight bool
	lastError     string
	lastNoticeAt  time.Time
}

func (g *llmOutageGuard) now() time.Time {
	if g.nowFn != nil {
		return g.nowFn()
	}
	return time.Now()
}

// RecordSuccess resets the outage circuit and reports whether it had been open.
func (g *llmOutageGuard) RecordSuccess() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	wasTripped := g.tripped
	g.consecutive = 0
	g.tripped = false
	g.backoffStep = 0
	g.cooldownUntil = time.Time{}
	g.probeInFlight = false
	g.lastError = ""
	g.lastNoticeAt = time.Time{}
	return wasTripped
}

// RecordInfraFailure registers an upstream LLM infrastructure error. Once the
// threshold is reached, it arms/extends exponential backoff cooldown and
// returns (true, waitDuration, consecutiveCount).
func (g *llmOutageGuard) RecordInfraFailure(err error) (tripped bool, wait time.Duration, consecutive int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.consecutive++
	g.probeInFlight = false
	if err != nil {
		g.lastError = strings.TrimSpace(err.Error())
		if len(g.lastError) > 200 {
			g.lastError = g.lastError[:200] + "…"
		}
	}
	if g.consecutive < llmOutageTripThreshold {
		return false, 0, g.consecutive
	}
	step := g.backoffStep
	if step >= len(llmOutageBackoffLadder) {
		step = len(llmOutageBackoffLadder) - 1
	}
	wait = llmOutageBackoffLadder[step]
	if g.backoffStep < len(llmOutageBackoffLadder)-1 {
		g.backoffStep++
	}
	g.tripped = true
	g.cooldownUntil = g.now().Add(wait)
	return true, wait, g.consecutive
}

// AcquireCall checks whether a caller may proceed with an LLM request right now.
// When the circuit is closed it returns (true, 0, "", false).
// When the circuit is open and cooldown has not elapsed it returns (false, rem, lastErr, false).
// When cooldown has elapsed (half-open), it admits ONE probe caller with
// (true, 0, "", true) and asks concurrent callers to wait llmOutageHalfOpenWait.
func (g *llmOutageGuard) AcquireCall() (allowed bool, wait time.Duration, lastErr string, isProbe bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.tripped {
		return true, 0, "", false
	}
	now := g.now()
	if now.Before(g.cooldownUntil) {
		return false, g.cooldownUntil.Sub(now), g.lastError, false
	}
	if g.probeInFlight {
		return false, llmOutageHalfOpenWait, g.lastError, false
	}
	g.probeInFlight = true
	return true, 0, g.lastError, true
}

// ReleaseProbe clears the in-flight half-open probe flag if a probe exits
// without recording either success or infra failure (e.g. context cancelled).
func (g *llmOutageGuard) ReleaseProbe() {
	g.mu.Lock()
	g.probeInFlight = false
	g.mu.Unlock()
}

// Active reports whether the outage circuit is currently tripped (either in
// cooldown or awaiting a successful half-open recovery probe).
func (g *llmOutageGuard) Active() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.tripped
}

// ShouldEmitNotice rate-limits user-facing outage notices to at most once per 10m.
func (g *llmOutageGuard) ShouldEmitNotice() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if !g.lastNoticeAt.IsZero() && now.Sub(g.lastNoticeAt) < 10*time.Minute {
		return false
	}
	g.lastNoticeAt = now
	return true
}

// Reset clears the outage state immediately (e.g. after switching LLM profile/key).
func (g *llmOutageGuard) Reset() {
	g.RecordSuccess()
}
