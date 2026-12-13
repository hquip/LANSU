package harness

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

const (
	defaultMaxDeferredSearches   = 12
	deferredSearchRepeatLimit    = 3
	deferredSearchEmptyStreakCap = 4
)

// deferredSearchSpin is the run-local stop-loss for SearchExtraTools idling:
// identical queries replay their earlier answer instead of re-searching, and a
// run that keeps searching (total cap, repeated queries or consecutive empty
// results) is told to stop discovering and work with the tools it already has.
type deferredSearchSpin struct {
	mu          sync.Mutex
	calls       int
	emptyStreak int
	repeats     map[string]int
	answers     map[string]string
}

func (r *Runner) resetDeferredSearchSpin() {
	r.searchSpin.mu.Lock()
	r.searchSpin.calls = 0
	r.searchSpin.emptyStreak = 0
	r.searchSpin.repeats = nil
	r.searchSpin.answers = nil
	r.searchSpin.mu.Unlock()
}

func normalizeDeferredQuery(query string) string {
	query = strings.ToLower(strings.TrimSpace(query))
	if rest, ok := strings.CutPrefix(query, "select:"); ok {
		names := []string{}
		for _, name := range strings.Split(rest, ",") {
			if name = strings.TrimSpace(name); name != "" {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		return "select:" + strings.Join(names, ",")
	}
	words := strings.Fields(query)
	sort.Strings(words)
	return strings.Join(words, " ")
}

func deferredSearchStopLoss(reason string) string {
	return "[tool-search stop-loss] " + reason + " No new search was executed. Stop calling SearchExtraTools: the tool you are looking for is not available in this session. Continue with the tools already visible or already discovered, or record what you verified and settle/hand back instead of retrying discovery."
}

// beforeDeferredSearch returns a non-empty reply when the search must not run
// (replayed duplicate or stop-loss). Otherwise the search proceeds and its
// outcome is reported through afterDeferredSearch.
func (r *Runner) beforeDeferredSearch(query string) string {
	key := normalizeDeferredQuery(query)
	limit := r.MaxDeferredSearches
	if limit == 0 {
		limit = defaultMaxDeferredSearches
	}
	s := &r.searchSpin
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.repeats == nil {
		s.repeats = map[string]int{}
		s.answers = map[string]string{}
	}
	if s.emptyStreak >= deferredSearchEmptyStreakCap {
		return deferredSearchStopLoss(fmt.Sprintf("The last %d searches matched no tools.", s.emptyStreak))
	}
	if limit > 0 && s.calls >= limit {
		return deferredSearchStopLoss(fmt.Sprintf("SearchExtraTools already ran %d times in this run (limit %d).", s.calls, limit))
	}
	if answer, seen := s.answers[key]; seen {
		s.repeats[key]++
		if s.repeats[key]+1 >= deferredSearchRepeatLimit {
			return deferredSearchStopLoss(fmt.Sprintf("The query %q was already searched %d times.", query, s.repeats[key]+1))
		}
		return "[duplicate search: identical query already answered earlier in this run; result repeated below, do not search it again]\n" + answer
	}
	s.calls++
	return ""
}

func (r *Runner) afterDeferredSearch(query, answer string, matches int) {
	key := normalizeDeferredQuery(query)
	s := &r.searchSpin
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.answers == nil {
		s.repeats = map[string]int{}
		s.answers = map[string]string{}
	}
	if matches == 0 {
		s.emptyStreak++
	} else {
		s.emptyStreak = 0
	}
	s.answers[key] = answer
}
