package db

import (
	"context"
	"database/sql"
	"errors"

	"github.com/jackc/pgx/v5/pgconn"
)

var (
	ErrConversationProjectNotFound = errors.New("conversation project not found")
	ErrConversationProjectNameUsed = errors.New("conversation project name already exists")
)

type ConversationProject struct {
	ID   int64  `json:"id"`
	Name string `json:"name"`
}

func (d *DB) ListConversationProjects(ctx context.Context) ([]ConversationProject, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, name FROM conversation_projects ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	projects := []ConversationProject{}
	for rows.Next() {
		var project ConversationProject
		if err := rows.Scan(&project.ID, &project.Name); err != nil {
			return nil, err
		}
		projects = append(projects, project)
	}
	return projects, rows.Err()
}

func (d *DB) CreateConversationProject(ctx context.Context, name string) (ConversationProject, error) {
	return scanConversationProject(d.QueryRowContext(ctx,
		`INSERT INTO conversation_projects(name) VALUES ($1) RETURNING id, name`, name))
}

func (d *DB) RenameConversationProject(ctx context.Context, id int64, name string) (ConversationProject, error) {
	return scanConversationProject(d.QueryRowContext(ctx,
		`UPDATE conversation_projects SET name=$2 WHERE id=$1 RETURNING id, name`, id, name))
}

func scanConversationProject(row *sql.Row) (ConversationProject, error) {
	var project ConversationProject
	err := row.Scan(&project.ID, &project.Name)
	if errors.Is(err, sql.ErrNoRows) {
		return project, ErrConversationProjectNotFound
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "idx_conversation_projects_name" {
		return project, ErrConversationProjectNameUsed
	}
	return project, err
}

func isConversationProjectForeignKeyError(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503" && pgErr.ConstraintName == "conversations_project_id_fkey"
}

func (d *DB) DeleteConversationProject(ctx context.Context, id int64) error {
	err := d.QueryRowContext(ctx, `DELETE FROM conversation_projects WHERE id=$1 RETURNING id`, id).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrConversationProjectNotFound
	}
	return err
}

// MoveConversation updates only the folder assignment. A nil projectID removes it.
func (d *DB) MoveConversation(ctx context.Context, id int64, projectID *int64) (*Conversation, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if projectID != nil {
		// Deleting a project locks the project before unassigning its conversations.
		// Use the same lock order when assigning a conversation.
		var project int64
		err := tx.QueryRowContext(ctx, `SELECT id FROM conversation_projects WHERE id=$1 FOR KEY SHARE`, *projectID).Scan(&project)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrConversationProjectNotFound
		}
		if err != nil {
			return nil, err
		}
	}
	conversation, err := scanConv(tx.QueryRowContext(ctx,
		`UPDATE conversations SET project_id=$2 WHERE id=$1 RETURNING `+convCols, id, projectID))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &conversation, nil
}

// taskConversationProjectIDTx resolves and key-share-locks the project folder
// of the controller conversation that owns taskID, if any.
func taskConversationProjectIDTx(ctx context.Context, tx *sql.Tx, taskID int64) (sql.NullInt64, error) {
	var projectID sql.NullInt64
	if taskID <= 0 {
		return projectID, nil
	}
	err := tx.QueryRowContext(ctx, `SELECT p.id FROM agent_task_runs r
JOIN conversations c ON c.id=r.conversation_id
JOIN conversation_projects p ON p.id=c.project_id
WHERE r.task_id=$1
LIMIT 1 FOR KEY SHARE OF p`, taskID).Scan(&projectID)
	if errors.Is(err, sql.ErrNoRows) {
		return sql.NullInt64{}, nil
	}
	return projectID, err
}
