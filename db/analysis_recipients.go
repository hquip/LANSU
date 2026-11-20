package db

import (
	"context"
	"database/sql"
	"fmt"
)

func addAnalysisRecipient(ctx context.Context, tx *sql.Tx, jobID int64, request DelegationRequest) error {
	if request.AnalysisTaskID == nil || request.RequestedByIntentID == nil {
		return nil
	}
	var valid bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM agent_delegations d JOIN agent_task_runs r ON r.task_id=d.analysis_task_id JOIN tasks t ON t.id=r.task_id JOIN exploration_nodes n ON n.exploration_id=t.exploration_id AND n.id=$2 WHERE d.id=$1 AND r.task_id=$3 AND r.executor_analysis_enabled AND d.agent_key IN('js_analyst','component_analyst') AND n.kind='intent' AND n.state='running' AND NOT t.paused AND t.status NOT IN('done','failed','timeout'))`, jobID, *request.RequestedByIntentID, *request.AnalysisTaskID).Scan(&valid); err != nil {
		return err
	}
	if !valid {
		return fmt.Errorf("分析接收者不是本任务的当前运行意图")
	}
	var primary sql.NullInt64
	if err := tx.QueryRowContext(ctx, `SELECT requested_by_intent_id FROM agent_delegations WHERE id=$1`, jobID).Scan(&primary); err != nil {
		return err
	}
	if primary.Valid && primary.Int64 == *request.RequestedByIntentID {
		return nil
	}
	_, err := tx.ExecContext(ctx, `INSERT INTO analysis_recipients(delegation_id,intent_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, jobID, *request.RequestedByIntentID)
	return err
}

type AnalysisReceipt struct {
	IntentID  int64 `json:"intent_id"`
	Collected bool  `json:"collected"`
}

func (d *DB) AnalysisReceipts(ctx context.Context, jobID int64) ([]AnalysisReceipt, error) {
	rows, err := d.QueryContext(ctx, `SELECT requested_by_intent_id,executor_collected FROM agent_delegations WHERE id=$1 AND requested_by_intent_id IS NOT NULL UNION SELECT intent_id,collected FROM analysis_recipients WHERE delegation_id=$1 ORDER BY 1`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []AnalysisReceipt{}
	for rows.Next() {
		var r AnalysisReceipt
		if err = rows.Scan(&r.IntentID, &r.Collected); err != nil {
			return nil, err
		}
		result = append(result, r)
	}
	return result, rows.Err()
}

func (d *DB) AnalysisRecipient(ctx context.Context, jobID, intentID int64) (bool, error) {
	var allowed bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM agent_delegations d WHERE d.id=$1 AND (d.requested_by_intent_id=$2 OR EXISTS(SELECT 1 FROM analysis_recipients r WHERE r.delegation_id=d.id AND r.intent_id=$2)))`, jobID, intentID).Scan(&allowed)
	return allowed, err
}
func (d *DB) CollectAnalysisRecipient(ctx context.Context, jobID, intentID int64) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `UPDATE analysis_recipients SET collected=true WHERE delegation_id=$1 AND intent_id=$2`, jobID, intentID); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE agent_delegations SET executor_collected=true WHERE id=$1 AND requested_by_intent_id=$2`, jobID, intentID); err != nil {
		return err
	}
	return tx.Commit()
}
func (d *DB) PendingAnalysisRecipients(ctx context.Context, jobID int64) ([]int64, error) {
	rows, err := d.QueryContext(ctx, `SELECT requested_by_intent_id FROM agent_delegations WHERE id=$1 AND requested_by_intent_id IS NOT NULL AND NOT executor_collected UNION SELECT intent_id FROM analysis_recipients WHERE delegation_id=$1 AND NOT collected`, jobID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err = rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}
