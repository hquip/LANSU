package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type AuthRequest struct {
	ID                       int64      `json:"id"`
	TaskID                   int64      `json:"task_id,string"`
	ProfileID                string     `json:"profile_id"`
	OwnerKey                 string     `json:"-"`
	IntentID                 *int64     `json:"intent_id,omitempty"`
	ConversationID           *int64     `json:"conversation_id,omitempty"`
	ControllerConversationID *int64     `json:"controller_conversation_id,omitempty"`
	AgentKey                 string     `json:"agent_key"`
	Kind                     string     `json:"kind"`
	State                    string     `json:"state"`
	Reason                   string     `json:"reason"`
	ProfileVersion           int64      `json:"profile_version"`
	CreatedAt                time.Time  `json:"created_at"`
	ExpiresAt                time.Time  `json:"expires_at"`
	ResolvedAt               *time.Time `json:"resolved_at,omitempty"`
	ResumedAt                *time.Time `json:"resumed_at,omitempty"`
	Label                    string     `json:"label"`
	Origin                   string     `json:"origin"`
	TaskName                 string     `json:"task_name"`
	TaskPaused               bool       `json:"task_paused"`
	TaskStatus               string     `json:"task_status"`
}

const authRequestColumns = `r.id,r.task_id,r.profile_id,r.owner_key,r.intent_id,r.conversation_id,r.controller_conversation_id,r.agent_key,r.kind,r.state,r.reason,r.profile_version,r.created_at,r.expires_at,r.resolved_at,r.resumed_at,COALESCE(p.metadata->>'label',''),COALESCE(p.metadata->>'origin',''),COALESCE(NULLIF(t.name,''),'任务 #'||t.id),t.paused,t.status`
const authRequestJoins = ` FROM task_auth_requests r JOIN tasks t ON t.id=r.task_id JOIN task_auth_profiles p ON p.id=r.profile_id AND p.task_id=r.task_id `

func scanAuthRequest(row interface{ Scan(...any) error }) (*AuthRequest, error) {
	r := &AuthRequest{}
	err := row.Scan(&r.ID, &r.TaskID, &r.ProfileID, &r.OwnerKey, &r.IntentID, &r.ConversationID, &r.ControllerConversationID, &r.AgentKey, &r.Kind, &r.State, &r.Reason, &r.ProfileVersion, &r.CreatedAt, &r.ExpiresAt, &r.ResolvedAt, &r.ResumedAt, &r.Label, &r.Origin, &r.TaskName, &r.TaskPaused, &r.TaskStatus)
	return r, err
}

func (d *DB) AuthRequest(ctx context.Context, id int64) (*AuthRequest, error) {
	return scanAuthRequest(d.QueryRowContext(ctx, "SELECT "+authRequestColumns+authRequestJoins+"WHERE r.id=$1 AND t.deleted_at IS NULL", id))
}

func (d *DB) CreateAuthRequest(ctx context.Context, in AuthRequest) (*AuthRequest, bool, error) {
	if in.TaskID <= 0 || in.ProfileID == "" || in.OwnerKey == "" || len(in.OwnerKey) > 128 || len(in.AgentKey) > 120 {
		return nil, false, errors.New("认证等待归属无效")
	}
	switch in.Kind {
	case "captcha", "qr", "otp", "mfa", "login_confirmation":
	default:
		return nil, false, errors.New("认证类型无效")
	}
	if in.ExpiresAt.IsZero() {
		in.ExpiresAt = time.Now().Add(15 * time.Minute)
	}
	if !in.ExpiresAt.After(time.Now()) || in.ExpiresAt.After(time.Now().Add(30*time.Minute)) {
		return nil, false, errors.New("认证等待期限无效")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer tx.Rollback()
	if err = LockTaskEvidenceTx(tx, in.TaskID); err != nil {
		return nil, false, err
	}
	var valid bool
	err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM tasks t JOIN task_auth_profiles p ON p.task_id=t.id WHERE t.id=$1 AND p.id=$2 AND t.deleted_at IS NULL AND ((NOT t.paused AND t.status IN ('created','running')) OR EXISTS(SELECT 1 FROM finding_retests rt JOIN findings f ON f.id=rt.finding_id WHERE rt.conversation_id=$3 AND rt.status='running' AND rt.purpose='retest' AND f.task_id=t.id)))`, in.TaskID, in.ProfileID, in.ConversationID).Scan(&valid)
	if err != nil || !valid {
		return nil, false, errors.New("任务或身份不可用于等待认证")
	}
	if in.IntentID != nil {
		err = tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id WHERE n.id=$1 AND t.id=$2 AND n.kind='intent')`, *in.IntentID, in.TaskID).Scan(&valid)
		if err != nil || !valid {
			return nil, false, errors.New("认证执行点不属于当前任务")
		}
	}
	_, err = tx.ExecContext(ctx, `UPDATE task_auth_requests SET state='expired',reason='authentication_timeout',resolved_at=now() WHERE task_id=$1 AND profile_id=$2 AND state='pending' AND expires_at<=now()`, in.TaskID, in.ProfileID)
	if err != nil {
		return nil, false, err
	}
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO task_auth_requests(task_id,profile_id,owner_key,intent_id,conversation_id,controller_conversation_id,agent_key,kind,profile_version,expires_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(task_id,profile_id,owner_key) WHERE state='pending' DO NOTHING RETURNING id`, in.TaskID, in.ProfileID, in.OwnerKey, in.IntentID, in.ConversationID, in.ControllerConversationID, in.AgentKey, in.Kind, in.ProfileVersion, in.ExpiresAt).Scan(&id)
	created := err == nil
	if errors.Is(err, sql.ErrNoRows) {
		err = tx.QueryRowContext(ctx, `SELECT id FROM task_auth_requests WHERE task_id=$1 AND profile_id=$2 AND owner_key=$3 AND state='pending'`, in.TaskID, in.ProfileID, in.OwnerKey).Scan(&id)
	}
	if err != nil {
		return nil, false, err
	}
	if err = tx.Commit(); err != nil {
		return nil, false, err
	}
	// Once committed, return the request ID even when the caller was stopped
	// immediately after INSERT. The owner must be able to seal its wait.
	readCtx, stop := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer stop()
	r, err := d.AuthRequest(readCtx, id)
	return r, created, err
}

func (d *DB) ListAuthRequests(ctx context.Context, taskID, conversationID int64, resolved bool) ([]AuthRequest, error) {
	rows, err := d.QueryContext(ctx, "SELECT "+authRequestColumns+authRequestJoins+`WHERE t.deleted_at IS NULL AND ($1::BIGINT=0 OR r.task_id=$1) AND ($2::BIGINT=0 OR r.conversation_id=$2 OR r.controller_conversation_id=$2) AND ((r.state='pending' AND r.expires_at>now()) OR ($3 AND r.created_at>now()-interval '24 hours')) ORDER BY CASE WHEN r.state='pending' THEN 0 ELSE 1 END,r.id DESC LIMIT 30`, taskID, conversationID, resolved)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AuthRequest{}
	for rows.Next() {
		r, e := scanAuthRequest(rows)
		if e != nil {
			return nil, e
		}
		out = append(out, *r)
	}
	return out, rows.Err()
}

func (d *DB) PendingAuthForProfile(ctx context.Context, taskID int64, profileID string) (bool, error) {
	var found bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM task_auth_requests WHERE task_id=$1 AND profile_id=$2 AND state='pending' AND expires_at>now())`, taskID, profileID).Scan(&found)
	return found, err
}

func (d *DB) CompleteAuthRequests(ctx context.Context, taskID int64, profileID string, version int64) (int64, error) {
	result, err := d.ExecContext(ctx, `UPDATE task_auth_requests r SET state='verified',profile_version=$3,reason='',resolved_at=now() FROM task_auth_profiles p,tasks t WHERE r.task_id=$1 AND r.profile_id=$2 AND r.state='pending' AND r.expires_at>now() AND p.id=r.profile_id AND p.task_id=r.task_id AND p.version=$3 AND p.metadata->>'state'='verified' AND (p.metadata->>'valid_until')::timestamptz>now() AND t.id=r.task_id AND t.deleted_at IS NULL AND ((NOT t.paused AND t.status IN ('created','running')) OR EXISTS(SELECT 1 FROM finding_retests rt JOIN findings f ON f.id=rt.finding_id WHERE rt.conversation_id=r.conversation_id AND rt.status='running' AND rt.purpose='retest' AND f.task_id=t.id))`, taskID, profileID, version)
	if err != nil {
		return 0, err
	}
	return result.RowsAffected()
}

func (d *DB) ConsumeAuthRequest(ctx context.Context, id, profileVersion int64) (bool, error) {
	result, err := d.ExecContext(ctx, `UPDATE task_auth_requests r SET resumed_at=now() FROM tasks t,task_auth_profiles p WHERE r.id=$1 AND r.state='verified' AND r.resumed_at IS NULL AND t.id=r.task_id AND t.deleted_at IS NULL AND ((NOT t.paused AND t.status IN ('created','running')) OR EXISTS(SELECT 1 FROM finding_retests rt JOIN findings f ON f.id=rt.finding_id WHERE rt.conversation_id=r.conversation_id AND rt.status='running' AND rt.purpose='retest' AND f.task_id=t.id)) AND p.id=r.profile_id AND p.task_id=r.task_id AND p.version=$2 AND p.metadata->>'state'='verified' AND (p.metadata->>'valid_until')::timestamptz>now()`, id, profileVersion)
	if err != nil {
		return false, err
	}
	n, err := result.RowsAffected()
	return n == 1, err
}

func (d *DB) EndAuthRequest(ctx context.Context, id int64, state, reason string) error {
	if state != "cancelled" && state != "expired" && state != "interrupted" {
		return errors.New("认证等待终态无效")
	}
	_, err := d.ExecContext(ctx, `UPDATE task_auth_requests SET state=$2,reason=$3,resolved_at=now() WHERE id=$1 AND state IN ('pending','verified') AND resumed_at IS NULL`, id, state, reason)
	return err
}

func (d *DB) RecoverAuthRequests() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	_, err = tx.Exec(`UPDATE tasks SET paused=true,pause_reason='paused_by_auth_restart',queued=false,queued_at=NULL,active_run_seconds=COALESCE(active_run_seconds,0)+CASE WHEN run_segment_started_at IS NULL THEN 0 ELSE GREATEST(0,FLOOR(EXTRACT(EPOCH FROM now()-run_segment_started_at)))::BIGINT END,run_segment_started_at=NULL WHERE NOT paused AND status IN ('created','running') AND id IN(SELECT task_id FROM task_auth_requests WHERE state IN ('pending','verified') AND resumed_at IS NULL)`)
	if err != nil {
		return fmt.Errorf("preserve interrupted authentication tasks: %w", err)
	}
	_, err = tx.Exec(`UPDATE task_auth_requests SET state='interrupted',reason='service_restarted',resolved_at=now() WHERE state IN ('pending','verified') AND resumed_at IS NULL`)
	if err != nil {
		return err
	}
	return tx.Commit()
}
