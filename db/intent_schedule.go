package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

type IntentSchedulingCounts struct {
	Ready   int `json:"ready"`
	Waiting int `json:"waiting_dependencies"`
}

func (s *ExplorationStore) IntentScheduling(ctx context.Context) (IntentSchedulingCounts, error) {
	var counts IntentSchedulingCounts
	err := s.db.QueryRowContext(ctx, `SELECT count(*) FILTER(WHERE `+intentReadyPredicate+`),count(*) FILTER(WHERE NOT(`+intentReadyPredicate+`)) FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='open'`, s.expID).Scan(&counts.Ready, &counts.Waiting)
	return counts, err
}

// IntentSchedulingBatch computes ready and waiting-dependency open intent counts
// for multiple explorations in a single SQL query.
func (d *DB) IntentSchedulingBatch(ctx context.Context, expIDs []int64) (map[int64]IntentSchedulingCounts, error) {
	out := make(map[int64]IntentSchedulingCounts, len(expIDs))
	if d == nil || len(expIDs) == 0 {
		return out, nil
	}
	rows, err := d.QueryContext(ctx, `SELECT exploration_id, count(*) FILTER(WHERE `+intentReadyPredicate+`), count(*) FILTER(WHERE NOT(`+intentReadyPredicate+`)) FROM exploration_nodes WHERE exploration_id=ANY($1::bigint[]) AND kind='intent' AND state='open' GROUP BY exploration_id`, expIDs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var expID int64
		var counts IntentSchedulingCounts
		if err := rows.Scan(&expID, &counts.Ready, &counts.Waiting); err != nil {
			return nil, err
		}
		out[expID] = counts
	}
	return out, rows.Err()
}

const intentReadyPredicate = `(NOT(exploration_nodes.payload?'depends_on') OR jsonb_typeof(exploration_nodes.payload->'depends_on')='array') AND NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(exploration_nodes.payload->'depends_on')='array' THEN exploration_nodes.payload->'depends_on' ELSE '[]'::jsonb END) dep(value) LEFT JOIN exploration_nodes prerequisite ON prerequisite.id::text=dep.value AND prerequisite.exploration_id=exploration_nodes.exploration_id AND prerequisite.kind='intent' WHERE prerequisite.id IS NULL OR prerequisite.state<>'done' OR COALESCE(prerequisite.payload#>>'{investigation,progress,status}','complete')<>'complete' OR COALESCE(prerequisite.payload#>>'{investigation,progress,validated}','true')<>'true')`

func (s *ExplorationStore) WaitingIntents(limit int) ([]*Node, error) {
	if limit < 1 || limit > 50 {
		limit = 20
	}
	rows, err := s.db.Query(`SELECT `+nodeCols+` FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='open' AND NOT(`+intentReadyPredicate+`) ORDER BY priority DESC,id LIMIT $2`, s.expID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}

const intentUnsatisfiableDepPredicate = `jsonb_typeof(exploration_nodes.payload->'depends_on')='array' AND jsonb_array_length(exploration_nodes.payload->'depends_on')>0 AND EXISTS(SELECT 1 FROM jsonb_array_elements_text(exploration_nodes.payload->'depends_on') dep(value) LEFT JOIN exploration_nodes prerequisite ON prerequisite.id::text=dep.value AND prerequisite.exploration_id=exploration_nodes.exploration_id AND prerequisite.kind='intent' WHERE prerequisite.id IS NULL OR prerequisite.state IN ('blocked','exhausted','stopped','deleted') OR (prerequisite.state='done' AND (COALESCE(prerequisite.payload#>>'{investigation,progress,status}','complete')<>'complete' OR COALESCE(prerequisite.payload#>>'{investigation,progress,validated}','true')<>'true')))`

// FailUnsatisfiableDependentIntents transitions open intents whose explicit
// depends_on prerequisites have reached a non-satisfiable terminal state
// (missing, deleted, blocked, exhausted, stopped, or done without a complete
// validated checkpoint) into state='blocked' (blocked_reason='dependency_failed').
// It iterates until a fixed point so multi-hop chains (A -> B -> C) all settle.
func (s *ExplorationStore) FailUnsatisfiableDependentIntents() ([]int64, error) {
	var all []int64
	for {
		rows, err := s.db.Query(`
			UPDATE exploration_nodes
			SET state='blocked',
			    completed_at=COALESCE(completed_at, now()),
			    blocked_reason='dependency_failed',
			    content_version=content_version+1
			WHERE exploration_id=$1 AND kind='intent' AND state='open' AND `+intentUnsatisfiableDepPredicate+`
			RETURNING id`, s.expID)
		if err != nil {
			return all, err
		}
		var batch []int64
		for rows.Next() {
			var id int64
			if err := rows.Scan(&id); err != nil {
				rows.Close()
				return all, err
			}
			batch = append(batch, id)
		}
		err = rows.Err()
		rows.Close()
		if err != nil {
			return all, err
		}
		if len(batch) == 0 {
			break
		}
		all = append(all, batch...)
	}
	slices.Sort(all)
	return all, nil
}

// Older intents without a checkpoint keep their existing done semantics. A
// recorded incomplete checkpoint never satisfies an explicit dependency.
func (s *ExplorationStore) prepareIntentSchedule(tx *sql.Tx, payload map[string]any, raw []byte, anchors []int64) (int64, []int64, error) {
	var deps []int64
	if value, exists := payload["depends_on"]; exists {
		b, _ := json.Marshal(value)
		if string(b) == "null" || json.Unmarshal(b, &deps) != nil || len(deps) > 8 {
			return 0, nil, fmt.Errorf("depends_on需为最多8个本任务前置意图编号")
		}
	}
	slices.Sort(deps)
	deps = slices.Compact(deps)
	for _, id := range deps {
		var valid bool
		if id <= 0 || tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state<>'deleted')`, id, s.expID).Scan(&valid) != nil || !valid {
			return 0, nil, fmt.Errorf("depends_on %d不属于本任务的有效意图", id)
		}
	}
	key := ""
	if value, exists := payload["work_key"]; exists {
		var ok bool
		key, ok = value.(string)
		if !ok || strings.TrimSpace(key) == "" || len(key) > 120 {
			return 0, nil, fmt.Errorf("work_key需为1到120字节的稳定工作标识")
		}
	}
	if key != "" {
		// The task admission lock is held by addNode, serializing competing
		// planners. Compare the original plan, ignoring server progress fields.
		var id int64
		var prior []byte
		err := tx.QueryRow(`SELECT id,payload-'investigation'-'_research_dispatch'-'research_inputs'-'research_results' FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND payload->>'work_key'=$2 ORDER BY id LIMIT 1`, s.expID, key).Scan(&id, &prior)
		if err == nil {
			var same bool
			if err = tx.QueryRow(`SELECT $1::jsonb=$2::jsonb`, string(prior), string(raw)).Scan(&same); err != nil {
				return 0, nil, err
			}
			var existing []int64
			rows, e := tx.Query(`SELECT asset_id FROM exploration_anchors WHERE node_id=$1 ORDER BY asset_id`, id)
			if e != nil {
				return 0, nil, e
			}
			for rows.Next() {
				var a int64
				if e = rows.Scan(&a); e != nil {
					rows.Close()
					return 0, nil, e
				}
				existing = append(existing, a)
			}
			e = rows.Err()
			rows.Close()
			if e != nil {
				return 0, nil, e
			}
			requested := append([]int64(nil), anchors...)
			slices.Sort(requested)
			requested = slices.Compact(requested)
			if !same || !slices.Equal(existing, requested) {
				return 0, nil, fmt.Errorf("work_key已用于其他工作内容；新一轮工作使用新标识")
			}
			return id, deps, nil
		}
		if err != sql.ErrNoRows {
			return 0, nil, err
		}
	}
	return 0, deps, nil
}
