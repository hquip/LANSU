package db

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"
)

// ExplorationStrategySettingKey stores the global JSON config for Step-1
// exploration controls (Online Reflexion, LATS-Lite branch pruning, Bootstrap).
const ExplorationStrategySettingKey = "exploration_strategy"

const (
	DefaultBranchStallLimit  = 3
	MinBranchStallLimit      = 2
	MaxBranchStallLimit      = 10
	DefaultBranchDemoteDelta = 4
	DefaultBranchBoostDelta  = 2
)

// ExplorationStrategyConfig controls LANSU's live blackboard strategy knobs.
type ExplorationStrategyConfig struct {
	BootstrapFastPath          bool `json:"bootstrap_fast_path"`
	BranchStallLimit           int  `json:"branch_stall_limit"`
	AutoReflectOnFailure       bool `json:"auto_reflect_on_failure"`
	AutoReflectOnFalsePositive bool `json:"auto_reflect_on_false_positive"`
}

// DefaultExplorationStrategyConfig returns safe defaults that keep legacy task
// creation behavior untouched while enabling Online Reflexion & LATS pruning.
func DefaultExplorationStrategyConfig() ExplorationStrategyConfig {
	return ExplorationStrategyConfig{
		BootstrapFastPath:          false,
		BranchStallLimit:           DefaultBranchStallLimit,
		AutoReflectOnFailure:       true,
		AutoReflectOnFalsePositive: true,
	}
}

// NormalizeExplorationStrategy clamps out-of-range values to safe bounds.
func NormalizeExplorationStrategy(cfg ExplorationStrategyConfig) ExplorationStrategyConfig {
	if cfg.BranchStallLimit <= 0 {
		cfg.BranchStallLimit = DefaultBranchStallLimit
	}
	if cfg.BranchStallLimit < MinBranchStallLimit {
		cfg.BranchStallLimit = MinBranchStallLimit
	}
	if cfg.BranchStallLimit > MaxBranchStallLimit {
		cfg.BranchStallLimit = MaxBranchStallLimit
	}
	return cfg
}

// GetExplorationStrategyConfig reads the persisted strategy config (or defaults).
func (d *DB) GetExplorationStrategyConfig() ExplorationStrategyConfig {
	def := DefaultExplorationStrategyConfig()
	if d == nil {
		return def
	}
	raw, ok, err := d.GetSetting(ExplorationStrategySettingKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return def
	}
	cfg := def
	if json.Unmarshal([]byte(raw), &cfg) != nil {
		return def
	}
	return NormalizeExplorationStrategy(cfg)
}

// SaveExplorationStrategyConfig persists the normalized strategy config.
func (d *DB) SaveExplorationStrategyConfig(cfg ExplorationStrategyConfig) (ExplorationStrategyConfig, error) {
	cfg = NormalizeExplorationStrategy(cfg)
	b, err := json.Marshal(cfg)
	if err != nil {
		return cfg, err
	}
	return cfg, d.SetSetting(ExplorationStrategySettingKey, string(b))
}

// Reflection is one structured online lesson pinned to a task's live blackboard.
type Reflection struct {
	ID            int64     `json:"id"`
	ExplorationID int64     `json:"exploration_id"`
	IntentID      *int64    `json:"intent_id,omitempty"`
	BranchRootID  *int64    `json:"branch_root_id,omitempty"`
	FindingID     *int64    `json:"finding_id,omitempty"`
	Source        string    `json:"source"`   // worker | planner | retester | human | system
	Category      string    `json:"category"` // dead_end | waf_blocked | false_positive | assumption_failed | tool_error | pivot
	Target        string    `json:"target"`
	FailedAction  string    `json:"failed_action"`
	RootCause     string    `json:"root_cause"`
	NextStrategy  string    `json:"next_strategy"`
	Severity      string    `json:"severity"` // high | medium | low
	Active        bool      `json:"active"`
	HitCount      int       `json:"hit_count"`
	CreatedAt     time.Time `json:"created_at"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// ReflectionInput captures fields needed to record an online reflection.
type ReflectionInput struct {
	IntentID     int64  `json:"intent_id,omitempty"`
	BranchRootID int64  `json:"branch_root_id,omitempty"`
	FindingID    int64  `json:"finding_id,omitempty"`
	Source       string `json:"source,omitempty"`
	Category     string `json:"category"`
	Target       string `json:"target"`
	FailedAction string `json:"failed_action"`
	RootCause    string `json:"root_cause"`
	NextStrategy string `json:"next_strategy"`
	Severity     string `json:"severity,omitempty"`
}

func normalizeReflectionSource(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "worker", "planner", "retester", "human", "system":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "worker"
	}
}

func normalizeReflectionCategory(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "dead_end", "waf_blocked", "false_positive", "assumption_failed", "tool_error", "pivot":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "dead_end"
	}
}

func normalizeReflectionSeverity(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "high", "medium", "low":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "medium"
	}
}

func clipRunes(s string, max int) string {
	s = utf8Clean(strings.TrimSpace(s))
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max])
}

// RecordReflection writes (or deduplicates and bumps hit_count on) an active
// online reflection for this exploration. When BranchRootID is omitted and
// IntentID is provided, it resolves the branch root automatically along the
// Fact-Intent causal chain.
func (s *ExplorationStore) RecordReflection(in ReflectionInput) (int64, bool, error) {
	source := normalizeReflectionSource(in.Source)
	category := normalizeReflectionCategory(in.Category)
	severity := normalizeReflectionSeverity(in.Severity)
	target := clipRunes(in.Target, 240)
	failedAction := clipRunes(in.FailedAction, 400)
	rootCause := clipRunes(in.RootCause, 800)
	nextStrategy := clipRunes(in.NextStrategy, 800)
	if failedAction == "" && rootCause == "" {
		return 0, false, fmt.Errorf("failed_action 和 root_cause 不能同时为空")
	}
	if failedAction == "" {
		failedAction = clipRunes(rootCause, 200)
	}
	if rootCause == "" {
		rootCause = failedAction
	}

	var intentPtr *int64
	if in.IntentID > 0 {
		// Ensure intent belongs to this exploration so FK never fails on stale ids.
		if n, err := s.GetNode(in.IntentID); err == nil && n != nil {
			v := in.IntentID
			intentPtr = &v
		}
	}
	branchRoot := in.BranchRootID
	if branchRoot <= 0 && intentPtr != nil {
		if rootID, err := s.BranchRootForNode(*intentPtr); err == nil && rootID > 0 {
			branchRoot = rootID
		}
	}
	var branchPtr *int64
	if branchRoot > 0 {
		v := branchRoot
		branchPtr = &v
	}
	var findingPtr *int64
	if in.FindingID > 0 {
		v := in.FindingID
		findingPtr = &v
	}

	// Deduplicate against an existing active reflection with identical
	// normalized (category, target, failed_action) in this exploration.
	var existingID int64
	err := s.db.QueryRow(`
		SELECT id FROM task_reflections
		WHERE exploration_id=$1 AND active=TRUE
		  AND category=$2
		  AND LOWER(TRIM(target))=LOWER(TRIM($3))
		  AND LOWER(TRIM(failed_action))=LOWER(TRIM($4))
		ORDER BY updated_at DESC LIMIT 1`,
		s.expID, category, target, failedAction).Scan(&existingID)
	if err == nil && existingID > 0 {
		_, uerr := s.db.Exec(`
			UPDATE task_reflections
			SET hit_count = hit_count + 1,
			    root_cause = CASE WHEN $2 <> '' THEN $2 ELSE root_cause END,
			    next_strategy = CASE WHEN $3 <> '' THEN $3 ELSE next_strategy END,
			    severity = CASE WHEN $4 = 'high' THEN 'high' ELSE severity END,
			    branch_root_id = COALESCE(branch_root_id, $5),
			    finding_id = COALESCE(finding_id, $6),
			    updated_at = now()
			WHERE id=$1 AND exploration_id=$7`,
			existingID, rootCause, nextStrategy, severity, branchPtr, findingPtr, s.expID)
		if uerr != nil {
			return 0, false, uerr
		}
		return existingID, true, nil
	}
	if err != nil && err != sql.ErrNoRows {
		return 0, false, err
	}

	var id int64
	err = s.db.QueryRow(`
		INSERT INTO task_reflections(
			exploration_id, intent_id, branch_root_id, finding_id,
			source, category, target, failed_action, root_cause, next_strategy, severity
		) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)
		RETURNING id`,
		s.expID, intentPtr, branchPtr, findingPtr,
		source, category, target, failedAction, rootCause, nextStrategy, severity,
	).Scan(&id)
	return id, false, err
}

// ListReflections lists reflections on this task's live blackboard, newest first.
func (s *ExplorationStore) ListReflections(activeOnly bool, limit int) ([]Reflection, error) {
	if limit <= 0 {
		limit = 30
	}
	if limit > 200 {
		limit = 200
	}
	query := `
		SELECT id, exploration_id, intent_id, branch_root_id, finding_id,
		       source, category, target, failed_action, root_cause, next_strategy,
		       severity, active, hit_count, created_at, updated_at
		FROM task_reflections
		WHERE exploration_id=$1`
	if activeOnly {
		query += ` AND active=TRUE`
	}
	query += ` ORDER BY updated_at DESC, id DESC LIMIT $2`
	rows, err := s.db.Query(query, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]Reflection, 0)
	for rows.Next() {
		var r Reflection
		var intentID, branchRootID, findingID sql.NullInt64
		if err := rows.Scan(
			&r.ID, &r.ExplorationID, &intentID, &branchRootID, &findingID,
			&r.Source, &r.Category, &r.Target, &r.FailedAction, &r.RootCause, &r.NextStrategy,
			&r.Severity, &r.Active, &r.HitCount, &r.CreatedAt, &r.UpdatedAt,
		); err != nil {
			return nil, err
		}
		if intentID.Valid {
			v := intentID.Int64
			r.IntentID = &v
		}
		if branchRootID.Valid {
			v := branchRootID.Int64
			r.BranchRootID = &v
		}
		if findingID.Valid {
			v := findingID.Int64
			r.FindingID = &v
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SetReflectionActive toggles whether a reflection remains active on the board.
func (s *ExplorationStore) SetReflectionActive(id int64, active bool) (bool, error) {
	res, err := s.db.Exec(`
		UPDATE task_reflections SET active=$1, updated_at=now()
		WHERE id=$2 AND exploration_id=$3`, active, id, s.expID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// DeleteReflection removes one reflection row from this exploration.
func (s *ExplorationStore) DeleteReflection(id int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM task_reflections WHERE id=$1 AND exploration_id=$2`, id, s.expID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n == 1, nil
}

// ── LATS-Lite Branch Health & Pruning ───────────────────────────────────────

// BranchHealth summarizes one top-level exploration branch rooted at RootIntentID.
type BranchHealth struct {
	RootIntentID      int64  `json:"root_intent_id"`
	RootSummary       string `json:"root_summary"`
	Status            string `json:"status"` // productive | cooling | pruned
	TotalIntents      int    `json:"total_intents"`
	OpenIntents       int    `json:"open_intents"`
	RunningIntents    int    `json:"running_intents"`
	DoneIntents       int    `json:"done_intents"`
	FailedIntents     int    `json:"failed_intents"`
	FactsYielded      int    `json:"facts_yielded"`
	FindingsYielded   int    `json:"findings_yielded"`
	ReflectionsCount  int    `json:"reflections_count"`
	ConsecutiveStalls int    `json:"consecutive_stalls"`
	PrunedIntents     int    `json:"pruned_intents"`
	LatestReflection  string `json:"latest_reflection,omitempty"`
}

// BranchAdjustResult records one LATS-Lite priority demotion or boost action.
type BranchAdjustResult struct {
	Action            string  `json:"action"` // demote | boost
	RootIntentID      int64   `json:"root_intent_id"`
	RootSummary       string  `json:"root_summary"`
	ConsecutiveStalls int     `json:"consecutive_stalls"`
	FindingsYielded   int     `json:"findings_yielded"`
	AffectedIntentIDs []int64 `json:"affected_intent_ids"`
}

func extractNodeSummary(payload json.RawMessage) string {
	var p map[string]any
	if json.Unmarshal(payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && strings.TrimSpace(s) != "" {
			return strings.TrimSpace(s)
		}
	}
	return ""
}

func isNegativeReflectionCategory(cat string) bool {
	switch cat {
	case "dead_end", "waf_blocked", "false_positive", "assumption_failed", "tool_error":
		return true
	default:
		return false
	}
}

type branchGraphData struct {
	nodes       map[int64]*Node
	parents     map[int64][]int64 // upstream via derived_from / spawns / yields
	yields      map[int64][]int64 // intent -> yielded facts/findings
	reflections []Reflection
}

func (s *ExplorationStore) loadBranchGraph() (*branchGraphData, error) {
	intents, err := s.ListByKind(KindIntent, 1000)
	if err != nil {
		return nil, err
	}
	facts, err := s.ListByKind(KindFact, 2000)
	if err != nil {
		return nil, err
	}
	findings, err := s.ListByKind(KindFinding, 1000)
	if err != nil {
		return nil, err
	}
	edges, err := s.Edges(10000)
	if err != nil {
		return nil, err
	}
	reflections, err := s.ListReflections(true, 200)
	if err != nil {
		// Graceful fallback if called before migration or on test double.
		reflections = nil
	}

	g := &branchGraphData{
		nodes:       make(map[int64]*Node, len(intents)+len(facts)+len(findings)),
		parents:     map[int64][]int64{},
		yields:      map[int64][]int64{},
		reflections: reflections,
	}
	for _, n := range intents {
		g.nodes[n.ID] = n
	}
	for _, n := range facts {
		g.nodes[n.ID] = n
	}
	for _, n := range findings {
		g.nodes[n.ID] = n
	}
	for _, e := range edges {
		switch e.Rel {
		case RelDerivedFrom, RelSpawns:
			g.parents[e.To] = append(g.parents[e.To], e.From)
		case RelYields:
			g.parents[e.To] = append(g.parents[e.To], e.From)
			g.yields[e.From] = append(g.yields[e.From], e.To)
		}
	}
	for k := range g.parents {
		sort.Slice(g.parents[k], func(i, j int) bool { return g.parents[k][i] < g.parents[k][j] })
	}
	return g, nil
}

// resolveBranchRoot walks upstream along Fact-Intent causality (derived_from,
// spawns, yields) using breadth-first search and returns the nearest top-level
// intent (minimum causal hop distance; highest ID on ties) whose upstream
// terminates at the origin fact or has no upstream intent. Preferring minimum
// distance prevents later intents that also cite an early shared fact from
// collapsing every branch onto the exploration's first root intent.
func (g *branchGraphData) resolveBranchRoot(nodeID int64) int64 {
	if nodeID <= 0 {
		return 0
	}
	type bfsItem struct {
		id   int64
		dist int
	}
	visited := map[int64]bool{}
	queue := []bfsItem{{id: nodeID, dist: 0}}
	bestRootID := int64(0)
	bestRootDist := -1
	bestAnyID := int64(0)
	bestAnyDist := -1
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if visited[cur.id] {
			continue
		}
		visited[cur.id] = true
		n := g.nodes[cur.id]
		if n != nil && n.Kind == KindFact && n.State == StateOrigin {
			continue
		}
		if n != nil && n.Kind == KindBegin {
			continue
		}
		if n != nil && n.Kind == KindIntent {
			if bestAnyDist < 0 || cur.dist < bestAnyDist || (cur.dist == bestAnyDist && cur.id > bestAnyID) {
				bestAnyID = cur.id
				bestAnyDist = cur.dist
			}
		}
		ups := g.parents[cur.id]
		hasRealUpstream := false
		for _, p := range ups {
			pn := g.nodes[p]
			if pn == nil {
				continue
			}
			if pn.Kind == KindBegin || (pn.Kind == KindFact && pn.State == StateOrigin) {
				continue
			}
			hasRealUpstream = true
			if !visited[p] {
				queue = append(queue, bfsItem{id: p, dist: cur.dist + 1})
			}
		}
		if n != nil && n.Kind == KindIntent && !hasRealUpstream {
			if bestRootDist < 0 || cur.dist < bestRootDist || (cur.dist == bestRootDist && cur.id > bestRootID) {
				bestRootID = cur.id
				bestRootDist = cur.dist
			}
		}
	}
	if bestRootID > 0 {
		return bestRootID
	}
	return bestAnyID
}

// BranchRootForNode returns the top-level intent ID anchoring nodeID's branch.
func (s *ExplorationStore) BranchRootForNode(nodeID int64) (int64, error) {
	if nodeID <= 0 {
		return 0, nil
	}
	g, err := s.loadBranchGraph()
	if err != nil {
		return 0, err
	}
	return g.resolveBranchRoot(nodeID), nil
}

// EvaluateBranchHealth computes deterministic LATS-Lite health metrics per
// top-level exploration branch.
func (s *ExplorationStore) EvaluateBranchHealth(stallLimit int) ([]BranchHealth, error) {
	if stallLimit < MinBranchStallLimit {
		stallLimit = DefaultBranchStallLimit
	}
	g, err := s.loadBranchGraph()
	if err != nil {
		return nil, err
	}
	return computeBranchHealth(g, stallLimit), nil
}

func computeBranchHealth(g *branchGraphData, stallLimit int) []BranchHealth {
	if stallLimit < MinBranchStallLimit {
		stallLimit = DefaultBranchStallLimit
	}
	negReflByIntent := map[int64]bool{}
	reflByBranch := map[int64][]Reflection{}
	for _, r := range g.reflections {
		if !r.Active {
			continue
		}
		if r.IntentID != nil && *r.IntentID > 0 && isNegativeReflectionCategory(r.Category) {
			negReflByIntent[*r.IntentID] = true
		}
		br := int64(0)
		if r.BranchRootID != nil && *r.BranchRootID > 0 {
			br = *r.BranchRootID
		} else if r.IntentID != nil && *r.IntentID > 0 {
			br = g.resolveBranchRoot(*r.IntentID)
		}
		if br > 0 {
			reflByBranch[br] = append(reflByBranch[br], r)
		}
	}

	intentsByBranch := map[int64][]*Node{}
	for _, n := range g.nodes {
		if n.Kind != KindIntent || n.State == StateIntentDeleted {
			continue
		}
		rootID := g.resolveBranchRoot(n.ID)
		if rootID <= 0 {
			rootID = n.ID
		}
		intentsByBranch[rootID] = append(intentsByBranch[rootID], n)
	}

	out := make([]BranchHealth, 0, len(intentsByBranch))
	for rootID, list := range intentsByBranch {
		sort.Slice(list, func(i, j int) bool { return list[i].ID > list[j].ID }) // newest first
		rootNode := g.nodes[rootID]
		rootSummary := ""
		if rootNode != nil {
			rootSummary = extractNodeSummary(rootNode.Payload)
		}
		bh := BranchHealth{
			RootIntentID: rootID,
			RootSummary:  rootSummary,
			TotalIntents: len(list),
		}
		var terminal []*Node
		for _, in := range list {
			switch in.State {
			case "open":
				bh.OpenIntents++
				var p map[string]any
				if json.Unmarshal(in.Payload, &p) == nil {
					if demoted, _ := p["lats_demoted"].(bool); demoted {
						bh.PrunedIntents++
					}
				}
			case "running", "paused":
				bh.RunningIntents++
			case "done":
				bh.DoneIntents++
				terminal = append(terminal, in)
			case "blocked", "exhausted", "stopped":
				bh.FailedIntents++
				terminal = append(terminal, in)
			}
			for _, yid := range g.yields[in.ID] {
				yn := g.nodes[yid]
				if yn == nil {
					continue
				}
				if yn.Kind == KindFinding {
					bh.FindingsYielded++
				} else if yn.Kind == KindFact && yn.State != StateOrigin && yn.State != "dismissed" {
					bh.FactsYielded++
				}
			}
		}

		// Walk terminal intents newest-first to count consecutive stalled attempts.
		for _, in := range terminal {
			hasFinding := false
			hasGoodFact := false
			for _, yid := range g.yields[in.ID] {
				yn := g.nodes[yid]
				if yn == nil {
					continue
				}
				if yn.Kind == KindFinding && yn.State != "dismissed" {
					hasFinding = true
				}
				if yn.Kind == KindFact && yn.State == "confirmed" {
					hasGoodFact = true
				}
			}
			stalled := false
			switch {
			case hasFinding:
				stalled = false
			case in.State == "blocked" || in.State == "exhausted" || in.State == "stopped":
				stalled = true
			case negReflByIntent[in.ID]:
				stalled = true
			case !hasGoodFact:
				stalled = true
			}
			if stalled {
				bh.ConsecutiveStalls++
			} else {
				break
			}
		}

		if rs := reflByBranch[rootID]; len(rs) > 0 {
			bh.ReflectionsCount = len(rs)
			latest := rs[0]
			bh.LatestReflection = fmt.Sprintf("[%s] %s", latest.Category, clipRunes(latest.RootCause, 120))
		}

		switch {
		case bh.ConsecutiveStalls >= stallLimit*2:
			// Even a branch that yielded an early finding enters stop-loss if
			// it subsequently stalls for 2x stallLimit consecutive intents.
			bh.Status = "pruned"
		case bh.FindingsYielded > 0:
			bh.Status = "productive"
		case bh.ConsecutiveStalls >= stallLimit:
			bh.Status = "pruned"
		case bh.ConsecutiveStalls >= stallLimit-1 && bh.ConsecutiveStalls > 0:
			bh.Status = "cooling"
		default:
			bh.Status = "productive"
		}
		out = append(out, bh)
	}

	// Order: pruned first (for visibility), then cooling, then productive; newest root first on ties.
	rank := map[string]int{"pruned": 0, "cooling": 1, "productive": 2}
	sort.Slice(out, func(i, j int) bool {
		if rank[out[i].Status] != rank[out[j].Status] {
			return rank[out[i].Status] < rank[out[j].Status]
		}
		return out[i].RootIntentID > out[j].RootIntentID
	})
	return out
}

// ApplyBranchPruning executes idempotent LATS-Lite frontier adjustments:
//   - Branches with status=="pruned" demote their remaining open intents by
//     DefaultBranchDemoteDelta (down to 0) so healthy branches run first.
//   - Branches with findings_yielded > 0 boost their remaining open intents by
//     DefaultBranchBoostDelta (up to 10) to focus exploitation on winning paths.
func (s *ExplorationStore) ApplyBranchPruning(stallLimit int) ([]BranchAdjustResult, error) {
	if stallLimit < MinBranchStallLimit {
		stallLimit = DefaultBranchStallLimit
	}
	g, err := s.loadBranchGraph()
	if err != nil {
		return nil, err
	}
	health := computeBranchHealth(g, stallLimit)
	var results []BranchAdjustResult

	// Index open intents by branch root.
	openByBranch := map[int64][]*Node{}
	for _, n := range g.nodes {
		if n.Kind == KindIntent && n.State == "open" {
			rootID := g.resolveBranchRoot(n.ID)
			if rootID <= 0 {
				rootID = n.ID
			}
			openByBranch[rootID] = append(openByBranch[rootID], n)
		}
	}

	for _, bh := range health {
		opens := openByBranch[bh.RootIntentID]
		if len(opens) == 0 {
			continue
		}
		switch {
		case bh.Status == "pruned":
			var affected []int64
			for _, in := range opens {
				var p map[string]any
				_ = json.Unmarshal(in.Payload, &p)
				if p == nil {
					p = map[string]any{}
				}
				if demoted, _ := p["lats_demoted"].(bool); demoted {
					continue
				}
				newPri := in.Priority - DefaultBranchDemoteDelta
				if newPri < 0 {
					newPri = 0
				}
				p["lats_demoted"] = true
				p["lats_branch_root"] = bh.RootIntentID
				p["lats_reason"] = fmt.Sprintf("分支 #%d 连续 %d 次意图未产出有效进展，自动降权让位", bh.RootIntentID, bh.ConsecutiveStalls)
				raw, _ := json.Marshal(p)
				res, uerr := s.db.Exec(`
					UPDATE exploration_nodes
					SET priority=$1, payload=$2::jsonb
					WHERE id=$3 AND exploration_id=$4 AND kind='intent' AND state='open'
					  AND NOT COALESCE((payload->>'lats_demoted')::boolean, false)`,
					newPri, string(jsonbClean(raw)), in.ID, s.expID)
				if uerr == nil {
					if n, _ := res.RowsAffected(); n == 1 {
						affected = append(affected, in.ID)
					}
				}
			}
			if len(affected) > 0 {
				sort.Slice(affected, func(i, j int) bool { return affected[i] < affected[j] })
				results = append(results, BranchAdjustResult{
					Action:            "demote",
					RootIntentID:      bh.RootIntentID,
					RootSummary:       bh.RootSummary,
					ConsecutiveStalls: bh.ConsecutiveStalls,
					FindingsYielded:   bh.FindingsYielded,
					AffectedIntentIDs: affected,
				})
			}

		case bh.FindingsYielded > 0 && bh.Status == "productive":
			var affected []int64
			for _, in := range opens {
				var p map[string]any
				_ = json.Unmarshal(in.Payload, &p)
				if p == nil {
					p = map[string]any{}
				}
				if boosted, _ := p["lats_boosted"].(bool); boosted {
					continue
				}
				// Never re-boost an intent that was already demoted by LATS.
				if demoted, _ := p["lats_demoted"].(bool); demoted {
					continue
				}
				newPri := in.Priority + DefaultBranchBoostDelta
				if newPri > 10 {
					newPri = 10
				}
				p["lats_boosted"] = true
				p["lats_branch_root"] = bh.RootIntentID
				p["lats_reason"] = fmt.Sprintf("分支 #%d 已产出 %d 条漏洞线索，自动提权集中深挖", bh.RootIntentID, bh.FindingsYielded)
				raw, _ := json.Marshal(p)
				res, uerr := s.db.Exec(`
					UPDATE exploration_nodes
					SET priority=$1, payload=$2::jsonb
					WHERE id=$3 AND exploration_id=$4 AND kind='intent' AND state='open'
					  AND NOT COALESCE((payload->>'lats_boosted')::boolean, false)
					  AND NOT COALESCE((payload->>'lats_demoted')::boolean, false)`,
					newPri, string(jsonbClean(raw)), in.ID, s.expID)
				if uerr == nil {
					if n, _ := res.RowsAffected(); n == 1 {
						affected = append(affected, in.ID)
					}
				}
			}
			if len(affected) > 0 {
				sort.Slice(affected, func(i, j int) bool { return affected[i] < affected[j] })
				results = append(results, BranchAdjustResult{
					Action:            "boost",
					RootIntentID:      bh.RootIntentID,
					RootSummary:       bh.RootSummary,
					ConsecutiveStalls: bh.ConsecutiveStalls,
					FindingsYielded:   bh.FindingsYielded,
					AffectedIntentIDs: affected,
				})
			}
		}
	}
	return results, nil
}
