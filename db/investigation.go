package db

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

type InvestigationEvidence struct {
	ToolUseID string `json:"tool_use_id,omitempty"`
	ID        string `json:"id"`
	Tool      string `json:"tool"`
	Digest    string `json:"digest"`
}
type InvestigationHypothesis struct {
	Question           string   `json:"question"`
	Expected           string   `json:"expected"`
	Observed           string   `json:"observed"`
	Alternative        string   `json:"alternative_explanation"`
	Verdict            string   `json:"verdict"`
	EvidenceIDs        []string `json:"evidence_ids"`
	ControlEvidenceIDs []string `json:"control_evidence_ids"`
}
type InvestigationProgress struct {
	CriteriaResults     []InvestigationCriterion  `json:"criteria_results,omitempty"`
	RunID               string                    `json:"run_id,omitempty"`
	Status              string                    `json:"status"`
	Summary             string                    `json:"summary"`
	BusinessPurpose     string                    `json:"business_purpose"`
	NormalBehavior      string                    `json:"normal_behavior"`
	SecurityBoundary    string                    `json:"security_boundary"`
	Hypotheses          []InvestigationHypothesis `json:"hypotheses,omitempty"`
	Unresolved          []string                  `json:"unresolved,omitempty"`
	NextAction          string                    `json:"next_action,omitempty"`
	ExpectedObservation string                    `json:"expected_observation,omitempty"`
	Blocker             string                    `json:"blocker,omitempty"`
	ResumeCondition     string                    `json:"resume_condition,omitempty"`
	FailedPaths         []string                  `json:"failed_paths,omitempty"`
	Evidence            []InvestigationEvidence   `json:"evidence,omitempty"`
	Fingerprint         string                    `json:"fingerprint,omitempty"`
	Validated           bool                      `json:"validated"`
	ReviewRequired      bool                      `json:"review_required,omitempty"`
	UpdatedAt           time.Time                 `json:"updated_at"`
}
type InvestigationCriterion struct {
	Index       int      `json:"criterion_index"`
	Observed    string   `json:"observed"`
	Outcome     string   `json:"outcome"`
	EvidenceIDs []string `json:"evidence_ids"`
}
type IntentInvestigation struct {
	RunID                       string                 `json:"run_id"`
	Runs                        int                    `json:"runs"`
	Continuations               int                    `json:"continuations"`
	WallSeconds                 int64                  `json:"wall_seconds,omitempty"`
	LastContinuationFingerprint string                 `json:"last_continuation_fingerprint,omitempty"`
	ResumeReason                string                 `json:"resume_reason,omitempty"`
	Progress                    *InvestigationProgress `json:"progress,omitempty"`
}

func InvestigationFromPayload(raw json.RawMessage) IntentInvestigation {
	var payload struct {
		Value IntentInvestigation `json:"investigation"`
	}
	_ = json.Unmarshal(raw, &payload)
	return payload.Value
}
func (s *ExplorationStore) BeginInvestigation(ctx context.Context, id int64) (IntentInvestigation, error) {
	var state IntentInvestigation
	token := make([]byte, 16)
	if _, err := rand.Read(token); err != nil {
		return state, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return state, err
	}
	defer tx.Rollback()
	var payload json.RawMessage
	if err = s.lockResearchTask(ctx, tx, false); err != nil {
		return state, err
	}
	var status string
	if err = tx.QueryRowContext(ctx, "SELECT payload,state FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE", id, s.expID).Scan(&payload, &status); err != nil {
		return state, err
	}
	if status != "running" {
		return state, ErrIntentStateConflict
	}
	state = InvestigationFromPayload(payload)
	state.RunID = hex.EncodeToString(token)
	state.Runs++
	raw, _ := json.Marshal(state)
	if _, err = tx.ExecContext(ctx, "UPDATE exploration_nodes SET payload=jsonb_set(payload,'{investigation}',$3::jsonb,true),content_version=content_version+1 WHERE id=$1 AND exploration_id=$2", id, s.expID, string(jsonbClean(raw))); err != nil {
		return state, err
	}
	return state, tx.Commit()
}
func (s *ExplorationStore) SaveInvestigation(ctx context.Context, id int64, runID string, value InvestigationProgress) error {
	value.RunID = runID
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > 65536 {
		return errors.New("investigation checkpoint exceeds budget")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if err = s.lockResearchTask(ctx, tx, false); err != nil {
		return err
	}
	result, err := tx.ExecContext(ctx, "UPDATE exploration_nodes SET payload=jsonb_set(payload,'{investigation,progress}',$4::jsonb,true),content_version=content_version+1 WHERE id=$1 AND exploration_id=$2 AND kind='intent' AND state='running' AND payload->'investigation'->>'run_id'=$3", id, s.expID, runID, string(jsonbClean(raw)))
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if n != 1 {
		return ErrIntentStateConflict
	}
	return tx.Commit()
}

// QueueInvestigationContinuation atomically reopens the same intent, preserving
// its transcript, scope and lineage. No new target or business request is created.
func (s *ExplorationStore) QueueInvestigationContinuation(ctx context.Context, id int64, runID string, limit int) (bool, string, error) {
	return s.QueueInvestigationContinuationBounded(ctx, id, runID, limit, 0, 0, true)
}

// QueueInvestigationContinuationBounded enforces cumulative wall-clock and
// zero-yield stop-loss guards in addition to continuation count and evidence fingerprint.
func (s *ExplorationStore) QueueInvestigationContinuationBounded(ctx context.Context, id int64, runID string, limit int, elapsedSec, maxWallSec int64, yielded bool) (bool, string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, "", err
	}
	defer tx.Rollback()
	if err = s.lockResearchTask(ctx, tx, false); err != nil {
		return false, "", err
	}
	var raw json.RawMessage
	var status string
	if err = tx.QueryRowContext(ctx, "SELECT payload,state FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent' FOR UPDATE", id, s.expID).Scan(&raw, &status); err != nil {
		return false, "", err
	}
	state := InvestigationFromPayload(raw)
	if status != "running" || state.RunID != runID {
		return false, "", ErrIntentStateConflict
	}
	if elapsedSec > 0 {
		state.WallSeconds += elapsedSec
	}
	progress := state.Progress
	reason := ""
	switch {
	case progress == nil || !progress.Validated || progress.RunID != runID || progress.Status != "continue":
		return false, "missing_valid_checkpoint", nil
	case limit <= 0 || state.Continuations >= limit:
		reason = "continuation_limit"
	case maxWallSec > 0 && state.WallSeconds >= maxWallSec:
		reason = "wall_budget_exhausted"
	case state.Continuations >= 1 && !yielded && len(progress.Hypotheses) == 0:
		reason = "continuation_no_yield"
	case len(progress.Evidence) == 0 || progress.Fingerprint == "" || progress.Fingerprint == state.LastContinuationFingerprint:
		reason = "no_new_evidence"
	default:
		reason = "continue_from_checkpoint"
		state.Continuations++
		state.LastContinuationFingerprint = progress.Fingerprint
	}
	state.ResumeReason = reason
	body, _ := json.Marshal(state)
	next := status
	if reason == "continue_from_checkpoint" {
		next = "open"
	}
	result, err := tx.ExecContext(ctx, "UPDATE exploration_nodes SET payload=jsonb_set(payload,'{investigation}',$3::jsonb,true),state=$4,completed_at=NULL,blocked_reason=NULL,content_version=content_version+1 WHERE id=$1 AND exploration_id=$2", id, s.expID, string(jsonbClean(body)), next)
	if err != nil {
		return false, "", err
	}
	if n, _ := result.RowsAffected(); n != 1 {
		return false, "", fmt.Errorf("intent disappeared")
	}
	return next == "open", reason, tx.Commit()
}

// FailedPathsForAssets returns a small, deduplicated set of persisted
// investigation failed_paths from OTHER intents in this exploration that are
// anchored to any of the given assets (excludeIntentID omits the caller's own
// intent). It lets a fresh worker taking over the same asset skip paths a prior
// worker already proved dead, without creating a second memory store: the data
// already lives on each intent's investigation progress. Scope is bounded to
// this exploration (s.expID) and the asset ids the caller already holds, so it
// never widens authorization.
func (s *ExplorationStore) FailedPathsForAssets(assetIDs []int64, excludeIntentID int64, max int) ([]string, error) {
	if len(assetIDs) == 0 || max <= 0 {
		return nil, nil
	}
	placeholders := make([]string, len(assetIDs))
	args := make([]any, 0, len(assetIDs)+2)
	for i, aid := range assetIDs {
		placeholders[i] = "$" + strconv.Itoa(i+1)
		args = append(args, aid)
	}
	args = append(args, s.expID, excludeIntentID)
	expArg := "$" + strconv.Itoa(len(assetIDs)+1)
	exclArg := "$" + strconv.Itoa(len(assetIDs)+2)
	query := `
SELECT DISTINCT en.id, en.payload
FROM exploration_anchors ea
JOIN exploration_nodes en ON en.id = ea.node_id
WHERE ea.asset_id IN (` + strings.Join(placeholders, ",") + `) AND en.exploration_id = ` + expArg + ` AND en.kind = 'intent' AND en.id <> ` + exclArg + `
ORDER BY en.id DESC`
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	seen := map[string]struct{}{}
	for rows.Next() {
		var id int64
		var payload []byte
		if err := rows.Scan(&id, &payload); err != nil {
			return nil, err
		}
		p := InvestigationFromPayload(payload).Progress
		if p == nil {
			continue
		}
		for _, fp := range p.FailedPaths {
			fp = strings.TrimSpace(fp)
			if fp == "" {
				continue
			}
			if _, ok := seen[fp]; ok {
				continue
			}
			seen[fp] = struct{}{}
			out = append(out, fp)
			if len(out) >= max {
				return out, rows.Err()
			}
		}
	}
	return out, rows.Err()
}
