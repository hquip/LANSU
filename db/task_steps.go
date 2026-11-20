package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"time"
)

type TaskStep struct {
	ID                       int64           `json:"id"`
	TaskID                   int64           `json:"task_id"`
	ControllerID             int64           `json:"controller_conversation_id"`
	RootRunID                string          `json:"-"`
	RequestedByIntentID      *int64          `json:"requested_by_intent_id,omitempty"`
	Kind                     string          `json:"kind"`
	ResourceID               int64           `json:"resource_id"`
	RequestKey               string          `json:"request_key"`
	Fingerprint              string          `json:"-"`
	Notes                    string          `json:"-"`
	DependsOn                []int64         `json:"depends_on"`
	State                    string          `json:"state"`
	ConversationID           *int64          `json:"conversation_id,omitempty"`
	DelegationID             *int64          `json:"delegation_id,omitempty"`
	RetestID                 *int64          `json:"retest_id,omitempty"`
	Result                   json.RawMessage `json:"result,omitempty"`
	AutoCollected            bool            `json:"auto_collected"`
	ExecutorCollected        bool            `json:"executor_collected"`
	InputEvidenceVersion     int64           `json:"input_evidence_version"`
	InputVerificationVersion int64           `json:"input_verification_version"`
	RetryOf                  *int64          `json:"retry_of,omitempty"`
	CreatedAt                time.Time       `json:"created_at"`
	StartedAt                *time.Time      `json:"started_at,omitempty"`
	FinishedAt               *time.Time      `json:"finished_at,omitempty"`
	UpdatedAt                time.Time       `json:"updated_at"`
}

const taskStepColumns = `id,task_id,controller_conversation_id,root_run_id,requested_by_intent_id,kind,resource_id,request_key,fingerprint,notes,depends_on,state,conversation_id,delegation_id,retest_id,result,auto_collected,executor_collected,updated_at,input_evidence_version,input_verification_version,retry_of,created_at,started_at,finished_at`

func scanTaskStep(row interface{ Scan(...any) error }) (*TaskStep, error) {
	var s TaskStep
	var deps []byte
	err := row.Scan(&s.ID, &s.TaskID, &s.ControllerID, &s.RootRunID, &s.RequestedByIntentID, &s.Kind, &s.ResourceID, &s.RequestKey, &s.Fingerprint, &s.Notes, &deps, &s.State, &s.ConversationID, &s.DelegationID, &s.RetestID, &s.Result, &s.AutoCollected, &s.ExecutorCollected, &s.UpdatedAt, &s.InputEvidenceVersion, &s.InputVerificationVersion, &s.RetryOf, &s.CreatedAt, &s.StartedAt, &s.FinishedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(deps, &s.DependsOn) != nil {
		return nil, errors.New("invalid step dependencies")
	}
	return &s, nil
}
func (d *DB) TaskStep(ctx context.Context, id int64) (*TaskStep, error) {
	return scanTaskStep(d.QueryRowContext(ctx, `SELECT `+taskStepColumns+` FROM agent_task_steps WHERE id=$1`, id))
}

func (d *DB) TaskStepReadOffset(ctx context.Context, id int64, executor bool) (int, error) {
	column := "auto_read_ranges"
	if executor {
		column = "executor_read_ranges"
	}
	var raw []byte
	if e := d.QueryRowContext(ctx, `SELECT `+column+` FROM agent_task_steps WHERE id=$1`, id).Scan(&raw); e != nil {
		return 0, e
	}
	var ranges [][2]int
	if e := json.Unmarshal(raw, &ranges); e != nil {
		return 0, e
	}
	if len(ranges) > 0 && ranges[0][0] == 0 {
		return ranges[0][1], nil
	}
	return 0, nil
}

func (d *DB) TaskStepByRequest(ctx context.Context, taskID, controllerID int64, key string) (*TaskStep, error) {
	return scanTaskStep(d.QueryRowContext(ctx, `SELECT `+taskStepColumns+` FROM agent_task_steps WHERE task_id=$1 AND controller_conversation_id=$2 AND request_key=$3`, taskID, controllerID, key))
}

// SameRequest compares caller-owned input, excluding platform-managed versions
// and execution state. Compare stored input so requests from older releases,
// whose fingerprints included mutable versions, remain retryable as well.
func (s *TaskStep) SameRequest(in TaskStep) bool {
	sameID := func(a, b *int64) bool { return a == nil && b == nil || a != nil && b != nil && *a == *b }
	return s.TaskID == in.TaskID && s.ControllerID == in.ControllerID &&
		s.RequestKey == in.RequestKey && s.Kind == in.Kind && s.ResourceID == in.ResourceID &&
		s.Notes == in.Notes && slices.Equal(s.DependsOn, in.DependsOn) &&
		sameID(s.RequestedByIntentID, in.RequestedByIntentID) && sameID(s.RetryOf, in.RetryOf)
}
func (d *DB) TaskSteps(ctx context.Context, taskID int64) ([]TaskStep, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+taskStepColumns+` FROM agent_task_steps WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskStep{}
	for rows.Next() {
		s, err := scanTaskStep(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *s)
	}
	return out, rows.Err()
}
func (d *DB) CreateTaskStep(ctx context.Context, in TaskStep) (*TaskStep, bool, error) {
	if in.TaskID <= 0 || in.ControllerID <= 0 || in.RootRunID == "" || in.RequestKey == "" || len(in.RequestKey) > 120 || len(in.Fingerprint) != 64 || len(in.Notes) > 12000 || len(in.DependsOn) > 8 {
		return nil, false, errors.New("invalid workflow step")
	}
	switch in.Kind {
	case "assets", "reproduce", "retest", "report":
	default:
		return nil, false, errors.New("unsupported workflow stage")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	var enabled bool
	if err = tx.QueryRowContext(ctx, `SELECT workflow_enabled FROM agent_task_runs WHERE task_id=$1 AND conversation_id=$2 FOR UPDATE`, in.TaskID, in.ControllerID).Scan(&enabled); err != nil || !enabled {
		return nil, false, errors.New("此任务未启用完整编排；旧任务权限保持不变")
	}
	existing, err := scanTaskStep(tx.QueryRowContext(ctx, `SELECT `+taskStepColumns+` FROM agent_task_steps WHERE task_id=$1 AND request_key=$2`, in.TaskID, in.RequestKey))
	if err != nil {
		return nil, false, err
	}
	if existing != nil {
		if !existing.SameRequest(in) {
			return nil, false, errors.New("request_key 已用于不同工作")
		}
		return existing, false, nil
	}
	var outstanding int
	if err = tx.QueryRowContext(ctx, `SELECT count(*) FROM agent_task_steps WHERE task_id=$1 AND NOT auto_collected`, in.TaskID).Scan(&outstanding); err != nil {
		return nil, false, err
	}
	if outstanding >= 16 {
		return nil, false, errors.New("请先收取已结束的流程结果，当前未结清步骤已达16项")
	}
	if in.RetryOf != nil {
		var originalTask int64
		var originalState string
		if err = tx.QueryRowContext(ctx, `SELECT task_id,state FROM agent_task_steps WHERE id=$1`, *in.RetryOf).Scan(&originalTask, &originalState); err != nil || originalTask != in.TaskID || originalState == "queued" || originalState == "running" || originalState == "completed" {
			return nil, false, errors.New("仅可为本任务已失败、受阻或中断的步骤创建新轮次")
		}
		var active bool
		if err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM agent_task_steps WHERE retry_of=$1 AND state IN('queued','running'))`, *in.RetryOf).Scan(&active); err != nil {
			return nil, false, err
		}
		if active {
			return nil, false, errors.New("此步骤已有新轮次排队或执行，请读取新轮次")
		}
	}
	seen := map[int64]bool{}
	for _, id := range in.DependsOn {
		if id <= 0 || seen[id] {
			return nil, false, errors.New("invalid duplicate dependency")
		}
		seen[id] = true
		var owner int64
		if err = tx.QueryRowContext(ctx, `SELECT task_id FROM agent_task_steps WHERE id=$1`, id).Scan(&owner); err != nil || owner != in.TaskID {
			return nil, false, errors.New("依赖步骤不属于本任务")
		}
	}
	if in.DependsOn == nil {
		in.DependsOn = []int64{}
	}
	deps, _ := json.Marshal(in.DependsOn)
	s, err := scanTaskStep(tx.QueryRowContext(ctx, `INSERT INTO agent_task_steps(task_id,controller_conversation_id,root_run_id,requested_by_intent_id,kind,resource_id,request_key,fingerprint,notes,depends_on,input_evidence_version,input_verification_version,retry_of) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13) RETURNING `+taskStepColumns, in.TaskID, in.ControllerID, in.RootRunID, in.RequestedByIntentID, in.Kind, in.ResourceID, in.RequestKey, in.Fingerprint, in.Notes, string(deps), in.InputEvidenceVersion, in.InputVerificationVersion, in.RetryOf))
	if err != nil {
		return nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, false, err
	}
	return s, true, nil
}
func (d *DB) FinishTaskStep(ctx context.Context, id int64, state string, result any) error {
	switch state {
	case "completed", "blocked", "failed", "cancelled", "interrupted":
	default:
		return errors.New("invalid terminal step state")
	}
	body, err := json.Marshal(result)
	if err != nil {
		return err
	}
	_, err = d.ExecContext(ctx, `UPDATE agent_task_steps SET state=$2,result=$3,finished_at=now(),updated_at=now() WHERE id=$1 AND state IN('queued','running')`, id, state, string(body))
	return err
}
func (d *DB) RecoverTaskSteps() error {
	_, err := d.Exec(`UPDATE agent_task_steps SET state='interrupted',result='{"reason":"服务重启，流程未自动重跑；已有业务记录保留"}',finished_at=now(),updated_at=now() WHERE state IN('queued','running')`)
	return err
}

// RecordTaskStepRead keeps the two consumers' byte coverage independent and
// durable. Reading an empty tail or a final page cannot acknowledge unread data.
func (d *DB) RecordTaskStepRead(ctx context.Context, id int64, executor bool, start, end, total int) (bool, int, error) {
	column := "auto_read_ranges"
	if executor {
		column = "executor_read_ranges"
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return false, 0, err
	}
	defer tx.Rollback()
	var raw, body []byte
	var state string
	if err = tx.QueryRowContext(ctx, `SELECT `+column+`,result,state FROM agent_task_steps WHERE id=$1 FOR UPDATE`, id).Scan(&raw, &body, &state); err != nil {
		return false, 0, err
	}
	if state == "queued" || state == "running" || start < 0 || end < start || end > total || len(body) != total {
		return false, 0, errors.New("结果读取范围已失效")
	}
	var ranges [][2]int
	if err = json.Unmarshal(raw, &ranges); err != nil {
		return false, 0, err
	}
	if end > start {
		ranges = append(ranges, [2]int{start, end})
	}
	sort.Slice(ranges, func(i, j int) bool { return ranges[i][0] < ranges[j][0] })
	merged := [][2]int{}
	for _, part := range ranges {
		if len(merged) == 0 || part[0] > merged[len(merged)-1][1] {
			merged = append(merged, part)
		} else if part[1] > merged[len(merged)-1][1] {
			merged[len(merged)-1][1] = part[1]
		}
	}
	if len(merged) > 4096 {
		return false, 0, errors.New("请从未读位置连续分段读取结果")
	}
	next := 0
	if len(merged) > 0 && merged[0][0] == 0 {
		next = merged[0][1]
	}
	raw, err = json.Marshal(merged)
	if err != nil {
		return false, 0, err
	}
	if _, err = tx.ExecContext(ctx, `UPDATE agent_task_steps SET `+column+`=$2 WHERE id=$1`, id, string(raw)); err != nil {
		return false, 0, err
	}
	if err = tx.Commit(); err != nil {
		return false, 0, err
	}
	return next == total, next, nil
}
