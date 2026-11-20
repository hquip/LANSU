package server

// plannerNoProgressLimit is the number of consecutive committed planning rounds
// with no new facts/findings after which the engine trips the circuit breaker and
// stops auto-spawning new intents. High enough to allow a few legitimate early
// recon rounds, low enough to stop a spinning/degenerate model quickly before it
// burns unbounded LLM calls.
const plannerNoProgressLimit = 8

// progressGuard tracks whether successive planning rounds make progress, measured
// by a count that only ever grows when the exploration graph gains new facts or
// findings. It trips after `limit` consecutive rounds that add nothing. Not safe
// for concurrent use: each task's planner loop is a single goroutine.
type progressGuard struct {
	best   int
	misses int
}

// observe records one round's progress count and reports whether the breaker
// should trip now. A count strictly greater than any seen before resets the miss
// streak; otherwise the streak grows and trips once it reaches `limit`.
func (g *progressGuard) observe(progress, limit int) bool {
	if progress > g.best {
		g.best = progress
		g.misses = 0
		return false
	}
	g.misses++
	return g.misses >= limit
}
