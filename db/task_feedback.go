package db

import (
	"context"
	"errors"
	"time"
)

type TaskFeedback struct {
	ID           int64     `json:"id"`
	TaskID       int64     `json:"task_id"`
	IntentID     int64     `json:"intent_id"`
	ControllerID int64     `json:"-"`
	Message      string    `json:"-"`
	State        string    `json:"state"`
	Outcome      string    `json:"outcome"`
	Note         string    `json:"note"`
	UpdatedAt    time.Time `json:"updated_at"`
}

const taskFeedbackColumns = `id,task_id,intent_id,controller_conversation_id,message,state,outcome,note,updated_at`

func (d *DB) TaskFeedbackByRequest(ctx context.Context, controller int64, key string) (TaskFeedback, error) {
	return scanTaskFeedback(d.QueryRowContext(ctx, `SELECT `+taskFeedbackColumns+` FROM agent_task_feedback WHERE controller_conversation_id=$1 AND request_key=$2`, controller, key))
}

func scanTaskFeedback(row interface{ Scan(...any) error }) (TaskFeedback, error) {
	var f TaskFeedback
	err := row.Scan(&f.ID, &f.TaskID, &f.IntentID, &f.ControllerID, &f.Message, &f.State, &f.Outcome, &f.Note, &f.UpdatedAt)
	return f, err
}

func (d *DB) QueueTaskFeedback(ctx context.Context, taskID, intentID, controller int64, key, message string) (TaskFeedback, error) {
	f, err := scanTaskFeedback(d.QueryRowContext(ctx, `INSERT INTO agent_task_feedback(task_id,intent_id,controller_conversation_id,request_key,message)
SELECT $1,$2,$3,$4,$5 FROM tasks t JOIN exploration_nodes n ON n.exploration_id=t.exploration_id JOIN agent_task_runs r ON r.task_id=t.id
WHERE t.id=$1 AND n.id=$2 AND n.kind='intent' AND r.conversation_id=$3 AND NOT t.paused AND t.status NOT IN('done','failed','timeout')
ON CONFLICT(controller_conversation_id,request_key) DO UPDATE SET request_key=EXCLUDED.request_key
RETURNING `+taskFeedbackColumns, taskID, intentID, controller, key, message))
	if err == nil && (f.TaskID != taskID || f.IntentID != intentID || f.Message != message) {
		return TaskFeedback{}, errors.New("request_key 已用于不同反馈")
	}
	return f, err
}

// Deliver one receipt at a time. A delivered receipt remains pending until the
// worker explicitly acknowledges it; a later message cannot skip that receipt.
func (d *DB) DeliverTaskFeedback(ctx context.Context, intentID int64) (TaskFeedback, error) {
	return scanTaskFeedback(d.QueryRowContext(ctx, `UPDATE agent_task_feedback SET state='delivered',updated_at=CASE WHEN state='queued' THEN now() ELSE updated_at END WHERE id=(SELECT id FROM agent_task_feedback WHERE intent_id=$1 AND state IN('queued','delivered') ORDER BY id LIMIT 1) RETURNING `+taskFeedbackColumns, intentID))
}

func (d *DB) AcknowledgeTaskFeedback(ctx context.Context, taskID, intentID, id int64, outcome, note string) (TaskFeedback, error) {
	if outcome != "accepted" && outcome != "blocked" && outcome != "not_applicable" {
		return TaskFeedback{}, errors.New("无效反馈处理结果")
	}
	return scanTaskFeedback(d.QueryRowContext(ctx, `UPDATE agent_task_feedback SET state='acknowledged',outcome=$4,note=$5,updated_at=now() WHERE id=$1 AND task_id=$2 AND intent_id=$3 AND (state='delivered' OR (state='acknowledged' AND outcome=$4 AND note=$5)) RETURNING `+taskFeedbackColumns, id, taskID, intentID, outcome, note))
}

func (d *DB) CloseTaskFeedback(ctx context.Context, intentID int64) error {
	_, err := d.ExecContext(ctx, `UPDATE agent_task_feedback SET state='unconsumed',note='执行者已退出，未确认处理；不会自动重派或恢复',updated_at=now() WHERE intent_id=$1 AND state IN('queued','delivered')`, intentID)
	return err
}

func (d *DB) RecoverTaskFeedback() error {
	_, err := d.Exec(`UPDATE agent_task_feedback SET state='interrupted',note='服务重启，未确认处理；不会自动恢复',updated_at=now() WHERE state IN('queued','delivered')`)
	return err
}

func (d *DB) TaskFeedbackList(ctx context.Context, taskID int64) ([]TaskFeedback, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+taskFeedbackColumns+` FROM agent_task_feedback WHERE task_id=$1 ORDER BY id DESC LIMIT 20`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := []TaskFeedback{}
	for rows.Next() {
		f, err := scanTaskFeedback(rows)
		if err != nil {
			return nil, err
		}
		items = append(items, f)
	}
	return items, rows.Err()
}
