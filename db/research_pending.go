package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var ErrResearchPending = errors.New("研究事项尚未逐项处置")

type ResearchPendingError struct{ Count int }

func (e *ResearchPendingError) Error() string {
	return fmt.Sprintf("%s：%d 项需要接管、复核或明确暂缓；请读取 research_list_pending", ErrResearchPending, e.Count)
}
func (e *ResearchPendingError) Unwrap() error { return ErrResearchPending }

type ResearchDispatch struct {
	Action            string   `json:"action"`
	BasisVersion      int64    `json:"basis_version"`
	Reason            string   `json:"reason"`
	ResumeCondition   string   `json:"resume_condition,omitempty"`
	SuccessorIntentID int64    `json:"successor_intent_id,omitempty"`
	FromIntentID      int64    `json:"from_intent_id,omitempty"`
	FactIDs           []int64  `json:"fact_ids,omitempty"`
	EvidenceIDs       []string `json:"evidence_ids,omitempty"`
	AcceptedOutput    string   `json:"accepted_output,omitempty"`
}
type ResearchPendingItem struct {
	ID               string            `json:"id"`
	Kind             string            `json:"kind"`
	SourceID         int64             `json:"source_id"`
	Version          int64             `json:"version"`
	State            string            `json:"state"`
	Title            string            `json:"title"`
	Summary          string            `json:"summary"`
	NextAction       string            `json:"next_action"`
	Blocker          string            `json:"blocker"`
	ResumeCondition  string            `json:"resume_condition"`
	Unresolved       []string          `json:"unresolved"`
	IntentID         int64             `json:"intent_id,omitempty"`
	OwnerIntentID    int64             `json:"owner_intent_id,omitempty"`
	OwnerState       string            `json:"owner_state,omitempty"`
	DispatchState    string            `json:"dispatch_state"`
	NeedsAttention   bool              `json:"needs_attention"`
	BlocksCompletion bool              `json:"blocks_completion"`
	Dispatch         *ResearchDispatch `json:"dispatch,omitempty"`
}
type ResearchPendingSummary struct {
	Total     int `json:"total"`
	Blocking  int `json:"blocking"`
	Attention int `json:"attention"`
	Active    int `json:"active"`
	Waiting   int `json:"waiting"`
	Deferred  int `json:"deferred"`
}
type ResearchPendingPage struct {
	Items      []ResearchPendingItem  `json:"items"`
	Summary    ResearchPendingSummary `json:"summary"`
	NextCursor string                 `json:"next_cursor,omitempty"`
	HasMore    bool                   `json:"has_more"`
}
type pendingQuerier interface {
	QueryContext(context.Context, string, ...any) (*sql.Rows, error)
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

// This projection reads the authoritative intent/case/chain rows directly.
// It has no recent-window cap and never depends on the cold-digest view.
const pendingCTE = `WITH raw_items AS(
 SELECT 'intent:'||n.id AS item_id,'intent'::text AS kind,n.id AS source_id,n.content_version AS version,n.state,
 COALESCE(n.payload->>'summary','') AS title,COALESCE(n.payload->'investigation'->'progress','{}'::jsonb) AS p,
 COALESCE(n.payload->'_research_dispatch','{}'::jsonb) AS d,n.id AS intent_id
 FROM exploration_nodes n WHERE n.exploration_id=$1 AND n.kind='intent' AND n.state<>'deleted'
 AND(n.state<>'done' OR
 (n.payload ? 'investigation' AND NOT(n.state='done' AND COALESCE(n.payload->'investigation'->'progress'->>'status','')='complete'
 AND COALESCE(n.payload->'investigation'->'progress'->>'validated','false')='true'
 AND COALESCE(n.payload->'investigation'->'progress'->>'run_id'=n.payload->'investigation'->>'run_id',false))))
 UNION ALL
 SELECT r.kind||':'||r.id,r.kind,r.id,r.version,COALESCE(r.payload->>'state',''),COALESCE(r.payload->>'title',''),
 r.payload,COALESCE(r.payload->'_research_dispatch','{}'::jsonb),COALESCE(NULLIF(r.payload->>'intent_id','')::bigint,0)
 FROM research_items r JOIN tasks t ON t.id=r.task_id
 WHERE t.exploration_id=$1 AND (
 (r.kind='case' AND COALESCE(r.payload->>'state','') NOT IN('closed','reviewed')) OR
 (r.kind='chain' AND COALESCE(r.payload->>'state','') NOT IN('reviewed','retracted')) OR
 (r.kind='service_change' AND COALESCE(r.payload->>'state','')<>'closed'))
), owner_items AS(
 SELECT s.*,COALESCE(NULLIF(s.d->>'basis_version','')::bigint,0)=s.version AS dispatch_current,
 o.id AS owner_id,COALESCE(o.state,'') AS owner_state,
 COALESCE(o.payload->'investigation'->'progress'->>'fingerprint','') AS owner_fingerprint,
 (o.state='done' AND o.payload->'investigation'->'progress'->>'status'='complete'
 AND o.payload->'investigation'->'progress'->>'validated'='true'
 AND o.payload->'investigation'->'progress'->>'run_id'=o.payload->'investigation'->>'run_id') AS owner_complete
 FROM raw_items s LEFT JOIN exploration_nodes o ON o.id=COALESCE(
 CASE WHEN COALESCE(NULLIF(s.d->>'basis_version','')::bigint,0)=s.version THEN NULLIF(s.d->>'successor_intent_id','')::bigint END,
 NULLIF(s.intent_id,0),0)
 AND o.exploration_id=$1 AND o.kind='intent' AND o.state<>'deleted'
), classified AS(
 SELECT *,
 CASE WHEN kind='intent' AND state IN('open','running') THEN 'active'
 WHEN dispatch_current AND d->>'action'='defer' THEN 'deferred'
 WHEN dispatch_current AND d->>'action'='ack_blocked' THEN 'waiting'
 WHEN dispatch_current AND d->>'action'='handoff' AND owner_state IN('open','running','paused') THEN 'handed_off'
 WHEN dispatch_current AND d->>'action'='handoff' THEN 'awaiting_reconciliation'
 WHEN state IN('open','running','paused') AND kind='intent' THEN 'active'
 WHEN kind='case' AND owner_state IN('open','running','paused') THEN 'active'
 ELSE 'attention' END AS dispatch_state
 FROM owner_items
) `

func pendingSummary(ctx context.Context, q pendingQuerier, expID int64) (ResearchPendingSummary, error) {
	var out ResearchPendingSummary
	err := q.QueryRowContext(ctx, pendingCTE+`SELECT count(*),
 count(*) FILTER(WHERE dispatch_state NOT IN('waiting','deferred')),
 count(*) FILTER(WHERE dispatch_state IN('attention','awaiting_reconciliation')),
 count(*) FILTER(WHERE dispatch_state IN('active','handed_off')),
 count(*) FILTER(WHERE dispatch_state='waiting'),count(*) FILTER(WHERE dispatch_state='deferred') FROM classified`, expID).
		Scan(&out.Total, &out.Blocking, &out.Attention, &out.Active, &out.Waiting, &out.Deferred)
	return out, err
}
func (s *ExplorationStore) ResearchPendingSummary(ctx context.Context) (ResearchPendingSummary, error) {
	return pendingSummary(ctx, s.db, s.expID)
}
func (s *ExplorationStore) ListResearchPending(ctx context.Context, cursor string, limit int, attentionOnly bool) (ResearchPendingPage, error) {
	var out ResearchPendingPage
	out.Items = []ResearchPendingItem{}
	if limit < 1 || limit > 50 || len(cursor) > 100 {
		return out, errors.New("未结清单分页范围无效")
	}
	summary, err := s.ResearchPendingSummary(ctx)
	if err != nil {
		return out, err
	}
	out.Summary = summary
	rows, err := s.db.QueryContext(ctx, pendingCTE+`SELECT item_id,kind,source_id,version,state,title,
 left(COALESCE(p->>'summary',p->>'observed',''),1024),left(COALESCE(p->>'next_action',''),1024),
 left(COALESCE(p->>'blocker',''),1024),left(COALESCE(NULLIF(d->>'resume_condition',''),p->>'resume_condition',''),1024),
 COALESCE(p->'unresolved',p->'unknowns','[]'::jsonb),intent_id,COALESCE(owner_id,0),owner_state,dispatch_state,d
 FROM classified WHERE item_id>$2 AND (NOT $4 OR dispatch_state IN('attention','awaiting_reconciliation'))
 ORDER BY item_id LIMIT $3`, s.expID, cursor, limit+1, attentionOnly)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var item ResearchPendingItem
		var unresolved, dispatch []byte
		if err = rows.Scan(&item.ID, &item.Kind, &item.SourceID, &item.Version, &item.State, &item.Title, &item.Summary, &item.NextAction, &item.Blocker, &item.ResumeCondition, &unresolved, &item.IntentID, &item.OwnerIntentID, &item.OwnerState, &item.DispatchState, &dispatch); err != nil {
			return out, err
		}
		_ = json.Unmarshal(unresolved, &item.Unresolved)
		if item.Unresolved == nil {
			item.Unresolved = []string{}
		}
		if string(dispatch) != "{}" {
			_ = json.Unmarshal(dispatch, &item.Dispatch)
		}
		item.NeedsAttention = item.DispatchState == "attention" || item.DispatchState == "awaiting_reconciliation"
		item.BlocksCompletion = item.DispatchState != "waiting" && item.DispatchState != "deferred"
		out.Items = append(out.Items, item)
	}
	if err = rows.Err(); err != nil {
		return out, err
	}
	if len(out.Items) > limit {
		out.Items = out.Items[:limit]
		out.HasMore = true
		out.NextCursor = out.Items[len(out.Items)-1].ID
	}
	return out, nil
}
func (s *ExplorationStore) CheckResearchCompletion(ctx context.Context) error {
	summary, err := s.ResearchPendingSummary(ctx)
	if err != nil {
		return err
	}
	if summary.Blocking > 0 {
		return &ResearchPendingError{Count: summary.Blocking}
	}
	return nil
}
func (d *DB) checkTaskResearchCompletionTx(ctx context.Context, tx *sql.Tx, id int64) error {
	var expID int64
	if err := tx.QueryRowContext(ctx, "SELECT exploration_id FROM tasks WHERE id=$1", id).Scan(&expID); err != nil {
		return err
	}
	summary, err := pendingSummary(ctx, tx, expID)
	if err != nil {
		return err
	}
	if summary.Blocking > 0 {
		return &ResearchPendingError{Count: summary.Blocking}
	}
	return nil
}
func ParseResearchPendingID(key string) (string, int64, error) {
	parts := strings.Split(key, ":")
	if len(parts) != 2 {
		return "", 0, errors.New("未结事项 ID 无效")
	}
	if parts[0] != "intent" && parts[0] != "case" && parts[0] != "chain" && parts[0] != "service_change" {
		return "", 0, errors.New("未结事项类型无效")
	}
	id, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || id <= 0 {
		return "", 0, errors.New("未结事项 ID 无效")
	}
	return parts[0], id, nil
}

func (d *DB) beginResearchCompletionGuard(id int64, status string, guarded bool) (*sql.Tx, error) {
	if status != "done" {
		return nil, nil
	}
	tx, err := d.BeginTx(context.Background(), nil)
	if err != nil {
		return nil, err
	}
	var current string
	if err = tx.QueryRow("SELECT status FROM tasks WHERE id=$1 FOR UPDATE", id).Scan(&current); err != nil {
		tx.Rollback()
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if guarded && IsTerminal(current) {
		return tx, nil
	}
	if err = d.checkTaskResearchCompletionTx(context.Background(), tx, id); err != nil {
		tx.Rollback()
		return nil, err
	}
	return tx, nil
}
func (s *ExplorationStore) lockResearchTask(ctx context.Context, tx *sql.Tx, allowTerminal bool) error {
	var id int64
	var status string
	err := tx.QueryRowContext(ctx, "SELECT id,status FROM tasks WHERE exploration_id=$1 FOR UPDATE", s.expID).Scan(&id, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	if !allowTerminal && IsTerminal(status) {
		return errors.New("任务已结束，请先显式恢复任务再创建或更新未结研究")
	}
	return LockTaskEvidenceTx(tx, id)
}
