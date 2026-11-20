package db

import "context"

func (s *ExplorationStore) RunningIntents() ([]*Node, error) {
	rows, err := s.db.Query("SELECT "+nodeCols+" FROM exploration_nodes WHERE exploration_id=$1 AND kind='intent' AND state='running' ORDER BY id", s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	return scanNodes(rows)
}
func (s *ExplorationStore) BlockingResearchIntentIDs(ctx context.Context) (map[int64]bool, error) {
	rows, err := s.db.QueryContext(ctx, pendingCTE+`SELECT DISTINCT id FROM (
 SELECT source_id AS id FROM classified WHERE kind='intent' AND p<>'{}'::jsonb AND dispatch_state NOT IN('waiting','deferred')
 UNION SELECT intent_id FROM classified WHERE kind<>'intent' AND intent_id>0 AND dispatch_state NOT IN('waiting','deferred')
 UNION SELECT owner_id FROM classified WHERE owner_id>0 AND dispatch_state NOT IN('waiting','deferred')
 ) ids`, s.expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[int64]bool{}
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}
