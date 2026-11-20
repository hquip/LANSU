package server

// plannerNoProgressLimit is the number of consecutive committed planning rounds
// with no new facts/findings after which the engine trips the circuit breaker and
// stops auto-spawning new intents. High enough to allow a few legitimate early
// recon rounds, low enough to stop a spinning/degenerate model quickly before it
// burns unbounded LLM calls.
const plannerNoProgressLimit = 8

// progressGuard tracks whether successive planning rounds make progress, measured
// by the current fact+finding count. It trips after `limit` consecutive rounds
// that add nothing. Not safe for concurrent use: each task's planner loop is a
// single goroutine (Resume replaces the guard instead of mutating it).
type progressGuard struct {
	last   int
	misses int
}

// observe records one round's progress count and reports whether the breaker
// should trip now. Growth over the previous round resets the miss streak. The
// baseline always follows the latest count, so a drop (intent hard-delete removes
// its facts) rebases instead of leaving an unreachable high-water mark.
func (g *progressGuard) observe(progress, limit int) bool {
	grew := progress > g.last
	g.last = progress
	if grew {
		g.misses = 0
		return false
	}
	g.misses++
	return g.misses >= limit
}
