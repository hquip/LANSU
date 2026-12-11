package db

import (
	"context"
	"strings"
	"time"
)

// QueuedConversationInput is one persisted steer or follow_up message queued
// for a conversation so pending interventions survive process restarts.
type QueuedConversationInput struct {
	ID             int64     `json:"id"`
	ConversationID int64     `json:"conversation_id"`
	Mode           string    `json:"mode"` // "steer" | "follow_up"
	Payload        string    `json:"payload"`
	CreatedAt      time.Time `json:"created_at"`
}

// LoadConversationInputQueue returns persisted (steer, followUp) payloads for
// conversationID ordered oldest-first.
func (d *DB) LoadConversationInputQueue(ctx context.Context, conversationID int64) (steer []string, followUp []string, err error) {
	if d == nil || conversationID <= 0 {
		return nil, nil, nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	rows, err := d.QueryContext(qctx,
		`SELECT mode, payload FROM conversation_input_queue WHERE conversation_id = $1 ORDER BY id ASC`,
		conversationID,
	)
	if err != nil {
		return nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var mode, payload string
		if scanErr := rows.Scan(&mode, &payload); scanErr != nil {
			return nil, nil, scanErr
		}
		switch mode {
		case "steer":
			steer = append(steer, payload)
		case "follow_up":
			followUp = append(followUp, payload)
		}
	}
	return steer, followUp, rows.Err()
}

// ReplaceConversationInputQueue atomically replaces the persisted steer and
// follow-up queues for conversationID inside a transaction.
func (d *DB) ReplaceConversationInputQueue(ctx context.Context, conversationID int64, steer, followUp []string) error {
	return d.replaceConversationInputQueue(ctx, conversationID, steer, followUp, nil)
}

func (d *DB) replaceConversationInputQueue(ctx context.Context, conversationID int64, steer, followUp []string, activity *Activity) error {
	if d == nil || conversationID <= 0 {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}
	qctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	tx, err := d.BeginTx(qctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.ExecContext(qctx, `DELETE FROM conversation_input_queue WHERE conversation_id = $1`, conversationID); err != nil {
		return err
	}
	insert := func(mode string, items []string) error {
		for _, item := range items {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if _, err := tx.ExecContext(qctx,
				`INSERT INTO conversation_input_queue(conversation_id, mode, payload) VALUES ($1, $2, $3)`,
				conversationID, mode, item,
			); err != nil {
				return err
			}
		}
		return nil
	}
	if err := insert("steer", steer); err != nil {
		return err
	}
	if err := insert("follow_up", followUp); err != nil {
		return err
	}
	if activity != nil {
		if _, err := appendConvActivity(qctx, tx, conversationID, *activity); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ConversationControlStore adapts *db.DB for one conversation to
// harness.ControlStore so ControlQueue persists across server restarts.
type ConversationControlStore struct {
	DB             *DB
	ConversationID int64
}

func (s ConversationControlStore) Load() ([]string, []string, error) {
	return s.LoadContext(context.Background())
}

func (s ConversationControlStore) LoadContext(ctx context.Context) ([]string, []string, error) {
	if s.DB == nil || s.ConversationID <= 0 {
		return nil, nil, nil
	}
	return s.DB.LoadConversationInputQueue(ctx, s.ConversationID)
}

func (s ConversationControlStore) Save(steer, followUp []string) error {
	return s.SaveContext(context.Background(), steer, followUp)
}

func (s ConversationControlStore) SaveContext(ctx context.Context, steer, followUp []string) error {
	if s.DB == nil || s.ConversationID <= 0 {
		return nil
	}
	return s.DB.ReplaceConversationInputQueue(ctx, s.ConversationID, steer, followUp)
}

// SaveWithActivity commits a newly queued user message and its history row together.
func (s ConversationControlStore) SaveWithActivity(ctx context.Context, steer, followUp []string, activity Activity) error {
	return s.DB.replaceConversationInputQueue(ctx, s.ConversationID, steer, followUp, &activity)
}
