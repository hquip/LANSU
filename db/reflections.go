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
	DefaultBranchStallLimit     = 3
	MinBranchStallLimit         = 2
	MaxBranchStallLimit         = 10
	DefaultBranchDemoteDelta    = 4
	DefaultBranchBoostDelta     = 2
	MaxActiveReflectionsPerTask = 30
)

// Branch-level effective-information / evidence-quality weights, mirroring the
// planner's P0-1 info-gain metric (server/planner_guard.go). A branch's value is
// the weighted sum of its deduped, quality-bearing yields — not a raw node count —
// so piling up low-value or duplicate nodes cannot inflate a branch while confirming
// a finding or widening the attack surface genuinely does.
const (
	branchWeightDistinctFact     = 1
	branchWeightAttackSurface    = 2
	branchWeightCandidateFinding = 3
	branchWeightEvidenceReady    = 8
	branchWeightConfirmedFinding = 12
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

// normalizeReflectionTargetKey extracts a canonical host[/seg1/seg2/seg3] or
// compact lower-cased key from a free-form reflection target so sibling workers
// describing the same endpoint with slightly different Chinese annotations match.
func normalizeReflectionTargetKey(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip parenthetical annotations and take the primary clause before list separators.
	for _, sep := range []string{"（", "(", "、", "；", ";", "→", "->"} {
		if idx := strings.Index(s, sep); idx > 0 {
			s = strings.TrimSpace(s[:idx])
		}
	}
	low := strings.ToLower(s)
	low = strings.TrimPrefix(low, "https://")
	low = strings.TrimPrefix(low, "http://")
	// Collapse spaces around path slashes ("www.kaggle.com /api/i/..." -> "www.kaggle.com/api/i/...").
	low = strings.ReplaceAll(low, " /", "/")
	fields := strings.Fields(low)
	if len(fields) == 0 {
		return ""
	}
	head := strings.TrimRight(fields[0], ".,:：")
	if strings.Contains(head, ".") || strings.HasPrefix(head, "/") {
		// Strip query/fragment and cap to host + 3 path segments.
		if q := strings.IndexAny(head, "?#"); q >= 0 {
			head = head[:q]
		}
		head = strings.TrimRight(head, "/")
		parts := strings.Split(head, "/")
		if len(parts) > 4 {
			parts = parts[:4]
		}
		return strings.Join(parts, "/")
	}
	return clipRunes(low, 64)
}

func reflectionTokens(s string) map[string]struct{} {
	out := map[string]struct{}{}
	var asciiBuf strings.Builder
	var hanRunes []rune
	flushASCII := func() {
		if asciiBuf.Len() >= 3 {
			out[asciiBuf.String()] = struct{}{}
		}
		asciiBuf.Reset()
	}
	flushHan := func() {
		if len(hanRunes) >= 2 {
			for i := 0; i+1 < len(hanRunes); i++ {
				out[string(hanRunes[i:i+2])] = struct{}{}
			}
		}
		hanRunes = hanRunes[:0]
	}
	for _, r := range strings.ToLower(s) {
		switch {
		case (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '_' || r == '-':
			flushHan()
			asciiBuf.WriteRune(r)
		case r >= 0x4e00 && r <= 0x9fff:
			flushASCII()
			hanRunes = append(hanRunes, r)
		default:
			flushASCII()
			flushHan()
		}
	}
	flushASCII()
	flushHan()
	return out
}

func reflectionJaccard(a, b map[string]struct{}) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if _, ok := b[k]; ok {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union <= 0 {
		return 0
	}
	return float64(inter) / float64(union)
}

func (s *ExplorationStore) bumpReflection(existingID int64, rootCause, nextStrategy, severity string, branchPtr, findingPtr *int64) error {
	_, err := s.db.Exec(`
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
	return err
}

// pruneExcessActiveReflections keeps at most MaxActiveReflectionsPerTask active
// rows per exploration by archiving the oldest lowest-priority non-human items.
func (s *ExplorationStore) pruneExcessActiveReflections(keepID int64) {
	if MaxActiveReflectionsPerTask <= 0 {
		return
	}
	_, _ = s.db.Exec(`
		WITH ranked AS (
			SELECT id,
			       ROW_NUMBER() OVER (
			           ORDER BY
			               CASE WHEN id = $2 THEN 0 WHEN source = 'human' THEN 1 WHEN source = 'retester' THEN 2 ELSE 3 END ASC,
			               CASE severity WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END ASC,
			               hit_count DESC,
			               updated_at DESC,
			               id DESC
			       ) AS rn
			FROM task_reflections
			WHERE exploration_id = $1 AND active = TRUE
		)
		UPDATE task_reflections
		SET active = FALSE, updated_at = now()
		WHERE id IN (SELECT id FROM ranked WHERE rn > $3)
		  AND exploration_id = $1`,
		s.expID, keepID, MaxActiveReflectionsPerTask)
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

	// 1. Fast exact deduplication against an existing active reflection.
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
		if uerr := s.bumpReflection(existingID, rootCause, nextStrategy, severity, branchPtr, findingPtr); uerr != nil {
			return 0, false, uerr
		}
		return existingID, true, nil
	}
	if err != nil && err != sql.ErrNoRows {
		return 0, false, err
	}

	// 2. Semantic/normalized-target deduplication against active reflections of
	//    the same category so sibling workers describing the same blocker or
	//    dead-end in slightly different prose bump hit_count instead of cloning.
	targetKey := normalizeReflectionTargetKey(target)
	inActionToks := reflectionTokens(failedAction + " " + rootCause)
	inFullToks := reflectionTokens(target + " " + failedAction)
	if rows, qerr := s.db.Query(`
		SELECT id, source, target, failed_action, root_cause
		FROM task_reflections
		WHERE exploration_id=$1 AND active=TRUE AND category=$2
		ORDER BY updated_at DESC, id DESC LIMIT 100`, s.expID, category); qerr == nil {
		var bestID int64
		var bestScore float64
		for rows.Next() {
			var cid int64
			var cSource, cTarget, cFailed, cCause string
			if serr := rows.Scan(&cid, &cSource, &cTarget, &cFailed, &cCause); serr != nil {
				continue
			}
			// Never silently merge a human reflection with an automated one unless exact match above hit.
			if cSource == "human" && source != "human" {
				continue
			}
			cKey := normalizeReflectionTargetKey(cTarget)
			sameTarget := targetKey != "" && cKey != "" && targetKey == cKey
			score := 0.0
			if sameTarget {
				if category == "waf_blocked" || category == "tool_error" {
					score = 0.80
				} else {
					sim := reflectionJaccard(inActionToks, reflectionTokens(cFailed+" "+cCause))
					if sim >= 0.35 {
						score = sim + 0.25
					}
				}
			} else {
				sim := reflectionJaccard(inFullToks, reflectionTokens(cTarget+" "+cFailed))
				if sim >= 0.55 {
					score = sim
				}
			}
			if score > bestScore {
				bestScore = score
				bestID = cid
			}
		}
		rows.Close()
		if bestID > 0 {
			if uerr := s.bumpReflection(bestID, rootCause, nextStrategy, severity, branchPtr, findingPtr); uerr != nil {
				return 0, false, uerr
			}
			return bestID, true, nil
		}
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
	if err != nil {
		return 0, false, err
	}

	// 3. When a pivot reflection announces a new path/strategy for a target,
	//    auto-archive older automated dead_end/assumption_failed/pivot entries
	//    on the same normalized target so stale entries do not pile up.
	if category == "pivot" && targetKey != "" {
		if rows, qerr := s.db.Query(`
			SELECT id, target FROM task_reflections
			WHERE exploration_id=$1 AND active=TRUE AND id<>$2
			  AND source <> 'human' AND source <> 'retester'
			  AND category IN ('dead_end','assumption_failed','pivot')
			ORDER BY updated_at DESC LIMIT 80`, s.expID, id); qerr == nil {
			var staleIDs []int64
			for rows.Next() {
				var cid int64
				var cTarget string
				if rows.Scan(&cid, &cTarget) == nil && normalizeReflectionTargetKey(cTarget) == targetKey {
					staleIDs = append(staleIDs, cid)
				}
			}
			rows.Close()
			for _, sid := range staleIDs {
				_, _ = s.db.Exec(`UPDATE task_reflections SET active=FALSE, updated_at=now() WHERE id=$1 AND exploration_id=$2`, sid, s.expID)
			}
		}
	}

	// 4. Enforce active blackboard cap so low-priority stale reflections are
	//    archived automatically instead of crowding out high-signal rules.
	s.pruneExcessActiveReflections(id)
	return id, false, nil
}

// CountReflections returns the true active and total reflection counts for this
// exploration without any pagination cap.
func (s *ExplorationStore) CountReflections() (active int, total int, err error) {
	err = s.db.QueryRow(`
		SELECT COUNT(*) FILTER (WHERE active), COUNT(*)
		FROM task_reflections
		WHERE exploration_id=$1`, s.expID).Scan(&active, &total)
	return active, total, err
}

// DeactivateDefenseReflections archives active system waf_blocked reflections
// created by defense_guard for host once traffic on that host has recovered.
func (s *ExplorationStore) DeactivateDefenseReflections(host string) (int64, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return 0, nil
	}
	res, err := s.db.Exec(`
		UPDATE task_reflections
		SET active=FALSE, updated_at=now()
		WHERE exploration_id=$1
		  AND active=TRUE
		  AND source='system'
		  AND category='waf_blocked'
		  AND LOWER(TRIM(target))=$2`, s.expID, host)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return n, nil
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
	RootIntentID          int64  `json:"root_intent_id"`
	RootSummary           string `json:"root_summary"`
	Status                string `json:"status"` // productive | cooling | pruned
	TotalIntents          int    `json:"total_intents"`
	OpenIntents           int    `json:"open_intents"`
	RunningIntents        int    `json:"running_intents"`
	DoneIntents           int    `json:"done_intents"`
	FailedIntents         int    `json:"failed_intents"`
	FactsYielded          int    `json:"facts_yielded"`
	FindingsYielded       int    `json:"findings_yielded"` // deduped live findings (excludes dismissed/suppressed/false_positive)
	DistinctFacts         int    `json:"distinct_facts"`
	CandidateFindings     int    `json:"candidate_findings"`
	EvidenceReadyFindings int    `json:"evidence_ready_findings"`
	ConfirmedFindings     int    `json:"confirmed_findings"`
	AttackSurface         int    `json:"attack_surface"`
	QualityFindings       int    `json:"quality_findings"` // weighted live-finding value (deduped, excludes dead states)
	BranchValue           int    `json:"branch_value"`     // weighted sum of deduped facts+assets+findings
	ReflectionsCount      int    `json:"reflections_count"`
	ConsecutiveStalls     int    `json:"consecutive_stalls"`
	PrunedIntents         int    `json:"pruned_intents"`
	LatestReflection      string `json:"latest_reflection,omitempty"`
}

// BranchAdjustResult records one LATS-Lite priority demotion or boost action.
type BranchAdjustResult struct {
	Action            string  `json:"action"` // demote | boost
	RootIntentID      int64   `json:"root_intent_id"`
	RootSummary       string  `json:"root_summary"`
	ConsecutiveStalls int     `json:"consecutive_stalls"`
	FindingsYielded   int     `json:"findings_yielded"`
	BranchValue       int     `json:"branch_value"`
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
	// findingVState maps a finding node id to its authoritative verification_state
	// (candidate|evidence_ready|confirmed|suppressed|false_positive|legacy) and
	// findingSig to its P0-3 correlation signature key. Both are nil when a caller
	// or test didn't populate them, in which case branch value falls back to the
	// node's own state.
	findingVState map[int64]string
	findingSig    map[int64]string
	// assetSourceNodes lists the exploration node that registered each distinct task
	// asset, used to attribute attack-surface growth to the discovering branch.
	assetSourceNodes []int64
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

	// Authoritative finding verification states + P0-3 signature keys, so branch
	// value weights by evidence quality and dedups re-reported findings instead of
	// trusting a possibly-stale node payload. Best-effort: on a pre-migration DB or
	// test double these stay empty and compute falls back to node state.
	g.findingVState = map[int64]string{}
	g.findingSig = map[int64]string{}
	if rows, qerr := s.db.Query(`
SELECT f.node_id, f.verification_state, COALESCE(f.correlation_signature_key,'')
FROM findings f
JOIN exploration_nodes n ON n.id = f.node_id
WHERE n.exploration_id = $1 AND n.kind = $2`, s.expID, KindFinding); qerr == nil {
		for rows.Next() {
			var nodeID int64
			var vstate, sig string
			if serr := rows.Scan(&nodeID, &vstate, &sig); serr != nil {
				break
			}
			if v := strings.TrimSpace(vstate); v != "" {
				g.findingVState[nodeID] = v
			}
			if k := strings.TrimSpace(sig); k != "" {
				g.findingSig[nodeID] = k
			}
		}
		rows.Close()
	}
	// Distinct task assets and the node that first registered each (one task per
	// exploration, so each link row is a distinct asset).
	if rows, qerr := s.db.Query(`
SELECT tal.source_node_id
FROM task_asset_links tal
JOIN tasks t ON t.id = tal.task_id
WHERE t.exploration_id = $1 AND tal.source_node_id IS NOT NULL`, s.expID); qerr == nil {
		for rows.Next() {
			var nodeID int64
			if serr := rows.Scan(&nodeID); serr != nil {
				break
			}
			if nodeID > 0 {
				g.assetSourceNodes = append(g.assetSourceNodes, nodeID)
			}
		}
		rows.Close()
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

	// Attribute each distinct task asset to the branch whose node first registered
	// it, so widening the attack surface credits the discovering branch.
	assetCountByBranch := map[int64]int{}
	for _, src := range g.assetSourceNodes {
		if src <= 0 {
			continue
		}
		if root := g.resolveBranchRoot(src); root > 0 {
			assetCountByBranch[root]++
		}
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
		distinctFactSet := map[string]bool{}
		bestFindingState := map[string]int{} // dedupKey -> best rank (3 confirmed / 2 evidence_ready / 1 candidate)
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
				switch yn.Kind {
				case KindFinding:
					// Dismissed/suppressed/false-positive findings earn ~0 branch value
					// so rejected or low-quality output can't inflate a branch. Live
					// findings are deduped by their P0-3 structured signature, keeping
					// only the highest-quality state per distinct finding so re-reporting
					// the same issue doesn't stack.
					if yn.State == "dismissed" {
						continue
					}
					vs := g.findingVerificationState(yn)
					if vs == "dismissed" || vs == "suppressed" || vs == "false_positive" {
						continue
					}
					key := g.findingDedupKey(yn)
					if key == "" {
						continue
					}
					if r := rankFindingState(vs); r > bestFindingState[key] {
						bestFindingState[key] = r
					}
				case KindFact:
					if yn.State == StateOrigin || yn.State == "dismissed" {
						continue
					}
					bh.FactsYielded++
					if yn.State == "confirmed" {
						distinctFactSet[normalizeFactContent(yn)] = true
					}
				}
			}
		}

		// Tally deduped, quality-weighted branch value from the best state seen per
		// distinct finding, reusing the planner's P0-1 info-gain weights.
		for _, r := range bestFindingState {
			switch r {
			case 3:
				bh.ConfirmedFindings++
			case 2:
				bh.EvidenceReadyFindings++
			default:
				bh.CandidateFindings++
			}
		}
		bh.FindingsYielded = bh.ConfirmedFindings + bh.EvidenceReadyFindings + bh.CandidateFindings
		bh.DistinctFacts = len(distinctFactSet)
		bh.AttackSurface = assetCountByBranch[rootID]
		bh.QualityFindings = bh.CandidateFindings*branchWeightCandidateFinding +
			bh.EvidenceReadyFindings*branchWeightEvidenceReady +
			bh.ConfirmedFindings*branchWeightConfirmedFinding
		bh.BranchValue = bh.DistinctFacts*branchWeightDistinctFact +
			bh.AttackSurface*branchWeightAttackSurface +
			bh.QualityFindings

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
					if vs := g.findingVerificationState(yn); vs != "suppressed" && vs != "false_positive" && vs != "dismissed" {
						hasFinding = true
					}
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
		case bh.QualityFindings > 0:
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
		if out[i].BranchValue != out[j].BranchValue {
			return out[i].BranchValue > out[j].BranchValue
		}
		return out[i].RootIntentID > out[j].RootIntentID
	})
	return out
}

// findingVerificationState returns the authoritative verification state for a
// finding node — the findings-table value when loaded, else its payload hint, else
// the node's own state — lowercased.
func (g *branchGraphData) findingVerificationState(n *Node) string {
	if n == nil {
		return ""
	}
	if g.findingVState != nil {
		if v, ok := g.findingVState[n.ID]; ok {
			if v = strings.TrimSpace(v); v != "" {
				return strings.ToLower(v)
			}
		}
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if v, _ := p["verification_state"].(string); strings.TrimSpace(v) != "" {
			return strings.ToLower(strings.TrimSpace(v))
		}
	}
	return strings.ToLower(strings.TrimSpace(n.State))
}

// findingDedupKey collapses re-reported findings within a branch: the P0-3
// correlation signature when present, else the node id. The signature is
// host-agnostic by design, so the same issue reported on several services
// earns one credit; under-counting is the safe side for a score that drives
// priority.
func (g *branchGraphData) findingDedupKey(n *Node) string {
	if n == nil {
		return ""
	}
	if g.findingSig != nil {
		if k := strings.TrimSpace(g.findingSig[n.ID]); k != "" {
			return "sig:" + k
		}
	}
	return fmt.Sprintf("node:%d", n.ID)
}

// rankFindingState ranks a live verification state so dedup keeps the best one.
func rankFindingState(s string) int {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "confirmed":
		return 3
	case "evidence_ready":
		return 2
	case "":
		return 0
	default:
		return 1 // candidate / legacy / other live state
	}
}

// normalizeFactContent mirrors ProgressMetrics' confirmed-fact dedup key
// (lowercased summary, else payload text) so branch distinct-fact counts align with
// the planner's effective-information-gain metric.
func normalizeFactContent(n *Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, _ := p["summary"].(string); strings.TrimSpace(s) != "" {
			return strings.ToLower(strings.TrimSpace(s))
		}
	}
	return strings.ToLower(strings.TrimSpace(string(n.Payload)))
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
					BranchValue:       bh.BranchValue,
					AffectedIntentIDs: affected,
				})
			}

		case bh.QualityFindings > 0 && bh.Status == "productive":
			var affected []int64
			for _, in := range opens {
				var p map[string]any
				_ = json.Unmarshal(in.Payload, &p)
				if p == nil {
					p = map[string]any{}
				}
				// Never re-boost an intent that was already demoted by LATS.
				if demoted, _ := p["lats_demoted"].(bool); demoted {
					continue
				}
				// Scale the boost by evidence quality: a confirmed branch earns a
				// deeper focus than one carrying only candidate leads.
				boostDelta := DefaultBranchBoostDelta
				switch {
				case bh.ConfirmedFindings > 0:
					boostDelta = DefaultBranchBoostDelta + 2
				case bh.EvidenceReadyFindings > 0:
					boostDelta = DefaultBranchBoostDelta + 1
				}
				// An intent boosted at a lower tier is topped up once its branch's
				// evidence improves; legacy boosts without a recorded delta count
				// as the default boost.
				applied := 0
				if boosted, _ := p["lats_boosted"].(bool); boosted {
					applied = DefaultBranchBoostDelta
					if v, ok := p["lats_boost_delta"].(float64); ok {
						applied = int(v)
					}
				}
				if boostDelta <= applied {
					continue
				}
				newPri := in.Priority + boostDelta - applied
				if newPri > 10 {
					newPri = 10
				}
				p["lats_boosted"] = true
				p["lats_boost_delta"] = boostDelta
				p["lats_branch_root"] = bh.RootIntentID
				p["lats_reason"] = fmt.Sprintf("分支 #%d 证据质量得分 %d（确认 %d/待证 %d/候选 %d），自动提权集中深挖", bh.RootIntentID, bh.BranchValue, bh.ConfirmedFindings, bh.EvidenceReadyFindings, bh.CandidateFindings)
				raw, _ := json.Marshal(p)
				res, uerr := s.db.Exec(`
					UPDATE exploration_nodes
					SET priority=$1, payload=$2::jsonb
					WHERE id=$3 AND exploration_id=$4 AND kind='intent' AND state='open'
					  AND COALESCE((payload->>'lats_boost_delta')::int,
					      CASE WHEN COALESCE((payload->>'lats_boosted')::boolean, false) THEN $6 ELSE 0 END) = $5
					  AND NOT COALESCE((payload->>'lats_demoted')::boolean, false)`,
					newPri, string(jsonbClean(raw)), in.ID, s.expID, applied, DefaultBranchBoostDelta)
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
					BranchValue:       bh.BranchValue,
					AffectedIntentIDs: affected,
				})
			}
		}
	}
	return results, nil
}
