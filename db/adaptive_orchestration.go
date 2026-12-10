package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// ValidCapabilityKinds enumerates accepted capability classifications.
var ValidCapabilityKinds = map[string]bool{
	"identity":       true,
	"role":           true,
	"tenant":         true,
	"decryption":     true,
	"endpoint":       true,
	"intranet_pivot": true,
}

// PublishCapabilityInput describes a verified runtime capability unlocked during exploration.
type PublishCapabilityInput struct {
	Kind        string   `json:"kind"`
	ScopeURL    string   `json:"scope_url"`
	Principal   string   `json:"principal"`
	Description string   `json:"description"`
	EvidenceID  int64    `json:"evidence_id"`
	SessionRef  string   `json:"session_ref"`
	Roles       []string `json:"roles"`
	Tenants     []string `json:"tenants"`
}

// TaskCapability is a versioned capability row stored in task_capabilities.
type TaskCapability struct {
	ID               int64     `json:"id"`
	TaskID           int64     `json:"task_id"`
	Kind             string    `json:"kind"`
	ContextKey       string    `json:"context_key"`
	ScopeURL         string    `json:"scope_url"`
	Principal        string    `json:"principal,omitempty"`
	Description      string    `json:"description"`
	EvidenceID       int64     `json:"evidence_id"`
	SourceIntentID   int64     `json:"source_intent_id,omitempty"`
	SessionRef       string    `json:"session_ref,omitempty"`
	State            string    `json:"state"`
	Revision         int       `json:"revision"`
	FollowupIntentID int64     `json:"followup_intent_id,omitempty"`
	CreatedAt        time.Time `json:"created_at"`
	UpdatedAt        time.Time `json:"updated_at"`
}

// PublishedCapability summarizes the outcome of PublishCapability.
type PublishedCapability struct {
	CapabilityID     int64 `json:"capability_id"`
	Revision         int   `json:"revision"`
	FollowupIntentID int64 `json:"followup_intent_id"`
	Created          bool  `json:"created"`
}

// AssertionInput records a structured (context_key, subject, predicate, value) claim tied to a fact.
type AssertionInput struct {
	FactID     int64           `json:"fact_id"`
	ContextKey string          `json:"context_key"`
	Subject    string          `json:"subject"`
	Predicate  string          `json:"predicate"`
	Value      json.RawMessage `json:"value"`
}

// AssertionResult summarizes a recorded assertion and any conflicts detected.
type AssertionResult struct {
	Recorded        bool    `json:"recorded"`
	ConflictIDs     []int64 `json:"conflict_ids,omitempty"`
	ReviewIntentIDs []int64 `json:"review_intent_ids,omitempty"`
}

// FactRevisionResult summarizes a cascading fact correction.
type FactRevisionResult struct {
	Corrected       bool    `json:"corrected"`
	OldFactID       int64   `json:"old_fact_id"`
	EvidenceID      int64   `json:"evidence_id"`
	AffectedIDs     []int64 `json:"affected_ids"`
	BlockedIntents  []int64 `json:"blocked_intents,omitempty"`
	ReopenedGoals   []int64 `json:"reopened_goals,omitempty"`
	ReviewIntentID  int64   `json:"review_intent_id"`
}

// OrchestrationStateSnapshot provides a compact view of capabilities, conflicts,
// revisions, and nodes marked for review.
type OrchestrationStateSnapshot struct {
	ActiveCapabilities int                 `json:"active_capabilities"`
	StaleCapabilities  int                 `json:"stale_capabilities"`
	PendingConflicts   int                 `json:"pending_conflicts"`
	CorrectionsCount   int                 `json:"corrections_count"`
	Capabilities       []TaskCapability    `json:"capabilities"`
	Conflicts          []map[string]any    `json:"conflicts"`
	Revisions          []map[string]any    `json:"revisions"`
	RequiresReview     []map[string]any    `json:"requires_review"`
}

// ValidateCapabilityInput validates and normalizes PublishCapabilityInput without DB access.
func ValidateCapabilityInput(in PublishCapabilityInput) (PublishCapabilityInput, string, error) {
	in.Kind = strings.ToLower(strings.TrimSpace(in.Kind))
	if !ValidCapabilityKinds[in.Kind] {
		return in, "", fmt.Errorf("kind 仅支持 identity/role/tenant/decryption/endpoint/intranet_pivot")
	}
	in.Description = strings.TrimSpace(in.Description)
	if in.Description == "" {
		return in, "", errors.New("description 不能为空")
	}
	if in.EvidenceID <= 0 {
		return in, "", errors.New("evidence_id 必须是有效的 observed fact 节点 id")
	}
	in.Principal = strings.TrimSpace(in.Principal)
	in.ScopeURL = strings.TrimSpace(in.ScopeURL)
	if in.ScopeURL != "" {
		u, err := url.Parse(in.ScopeURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https" && in.Kind != "intranet_pivot") {
			return in, "", errors.New("scope_url 格式无效（非 intranet_pivot 须为 http/https URL）")
		}
		if u.User != nil {
			return in, "", errors.New("scope_url 不得内嵌明文凭据")
		}
		u.RawQuery = ""
		u.Fragment = ""
		in.ScopeURL = u.String()
	}
	in.SessionRef = strings.TrimSpace(in.SessionRef)
	if in.SessionRef != "" && (strings.Contains(in.SessionRef, "..") || strings.Contains(in.SessionRef, "\\") || strings.HasPrefix(in.SessionRef, "/")) {
		return in, "", errors.New("session_ref 仅支持当前任务相对产物路径，禁止越目录或传明文 Cookie/Token")
	}
	roles := normalizeSortedStrings(in.Roles)
	tenants := normalizeSortedStrings(in.Tenants)
	in.Roles = roles
	in.Tenants = tenants

	h := sha256.New()
	keyPayload, _ := json.Marshal([]any{in.ScopeURL, in.Principal, roles, tenants})
	_, _ = h.Write(keyPayload)
	return in, hex.EncodeToString(h.Sum(nil)), nil
}

func normalizeSortedStrings(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func (s *ExplorationStore) verifyActiveObservedFactTx(ctx context.Context, tx *sql.Tx, factID int64) (json.RawMessage, error) {
	var raw []byte
	var confidence string
	err := tx.QueryRowContext(ctx, `
SELECT payload, COALESCE(payload->>'confidence','')
FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='fact' AND state='confirmed' AND COALESCE(assessment_state,'active')='active'`,
		factID, s.expID).Scan(&raw, &confidence)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("节点 #%d 不是本任务当前有效的 confirmed fact", factID)
	}
	if err != nil {
		return nil, err
	}
	if confidence != "" && confidence != "observed" {
		return nil, fmt.Errorf("证据 #%d 的 confidence=%q，必须为 observed 实测事实", factID, confidence)
	}
	return json.RawMessage(raw), nil
}

func (s *ExplorationStore) insertAdaptiveIntentTx(ctx context.Context, tx *sql.Tx, summary string, extra map[string]any, parentID int64, priority int) (int64, error) {
	payload := map[string]any{"summary": utf8Clean(summary)}
	for k, v := range extra {
		payload[k] = v
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `
INSERT INTO exploration_nodes(exploration_id, kind, payload, priority, state, origin)
VALUES ($1, 'intent', $2::jsonb, $3, 'open', 'adaptive')
RETURNING id`, s.expID, string(jsonbClean(raw)), priority).Scan(&id); err != nil {
		return 0, err
	}
	if parentID > 0 && parentID != id {
		_, _ = tx.ExecContext(ctx, `
INSERT INTO exploration_edges(exploration_id, src_id, rel, dst_id)
VALUES ($1, $2, 'derived_from', $3) ON CONFLICT DO NOTHING`, s.expID, parentID, id)
	}
	return id, nil
}

// PublishCapability registers a verified capability and auto-dispatches a
// high-priority incremental-surface intent bound to its version.
func (s *ExplorationStore) PublishCapability(ctx context.Context, taskID, ownerIntentID int64, rawIn PublishCapabilityInput) (*PublishedCapability, error) {
	if s == nil || taskID <= 0 {
		return nil, errors.New("需要有效任务存储上下文")
	}
	in, ctxKey, err := ValidateCapabilityInput(rawIn)
	if err != nil {
		return nil, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := s.verifyActiveObservedFactTx(ctx, tx, in.EvidenceID); err != nil {
		return nil, err
	}
	var existingID, existingFollowup int64
	var existingState string
	var existingRev int
	err = tx.QueryRowContext(ctx, `
SELECT id, state, revision, COALESCE(followup_intent_id,0)
FROM task_capabilities
WHERE task_id=$1 AND kind=$2 AND context_key=$3
FOR UPDATE`, taskID, in.Kind, ctxKey).Scan(&existingID, &existingState, &existingRev, &existingFollowup)
	if err == nil && existingState == "active" {
		if err := tx.Commit(); err != nil {
			return nil, err
		}
		return &PublishedCapability{
			CapabilityID:     existingID,
			Revision:         existingRev,
			FollowupIntentID: existingFollowup,
			Created:          false,
		}, nil
	}
	if err != nil && err != sql.ErrNoRows {
		return nil, err
	}

	var capID int64
	var rev int
	var srcIntent any
	if ownerIntentID > 0 {
		srcIntent = ownerIntentID
	}
	err = tx.QueryRowContext(ctx, `
INSERT INTO task_capabilities(task_id, kind, context_key, scope_url, principal, description, evidence_id, source_intent_id, session_ref, state, revision)
VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'active',1)
ON CONFLICT (task_id, kind, context_key) DO UPDATE SET
    state='active',
    revision=task_capabilities.revision+1,
    scope_url=EXCLUDED.scope_url,
    principal=EXCLUDED.principal,
    description=EXCLUDED.description,
    evidence_id=EXCLUDED.evidence_id,
    source_intent_id=EXCLUDED.source_intent_id,
    session_ref=EXCLUDED.session_ref,
    updated_at=now()
RETURNING id, revision`,
		taskID, in.Kind, ctxKey, in.ScopeURL, in.Principal, in.Description, in.EvidenceID, srcIntent, in.SessionRef,
	).Scan(&capID, &rev)
	if err != nil {
		return nil, err
	}

	scopeLabel := in.ScopeURL
	if scopeLabel == "" {
		scopeLabel = in.Description
	}
	var summary string
	if in.Kind == "intranet_pivot" {
		summary = fmt.Sprintf("内网/跳板能力 #%d(v%d) 已解锁：%s。基于证据 #%d 推进内网存活段、核心中间件与横向目标探测，并将发现的新主机/服务写回 insert_assets 与 record_fact；若通道断开立即调用 invalidate_capability。", capID, rev, scopeLabel, in.EvidenceID)
	} else {
		summary = fmt.Sprintf("关键能力 #%d(v%d, %s) 已验证：%s（主体：%s）。基于证据 #%d 优先展开增量业务面（新增路由/角色/租户/受保护接口与加解密后业务操作）；若凭据或能力失效立即记录 observed 事实并调用 invalidate_capability。", capID, rev, in.Kind, scopeLabel, in.Principal, in.EvidenceID)
	}
	followupID, err := s.insertAdaptiveIntentTx(ctx, tx, summary, map[string]any{
		"capability_id":       capID,
		"capability_revision": rev,
		"capability_kind":     in.Kind,
		"roles":               in.Roles,
		"tenants":             in.Tenants,
		"work_key":            fmt.Sprintf("capability-%d-v%d", capID, rev),
	}, in.EvidenceID, 9)
	if err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO intent_capability_deps(task_id, intent_id, capability_id, capability_revision)
VALUES ($1,$2,$3,$4) ON CONFLICT (intent_id, capability_id) DO UPDATE SET capability_revision=EXCLUDED.capability_revision`,
		taskID, followupID, capID, rev); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE task_capabilities SET followup_intent_id=$2 WHERE id=$1`, capID, followupID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &PublishedCapability{
		CapabilityID:     capID,
		Revision:         rev,
		FollowupIntentID: followupID,
		Created:          true,
	}, nil
}

// InvalidateCapability marks a capability stale and automatically blocks queued
// intents that depend on it so workers do not burn turns on expired sessions/pivots.
func (s *ExplorationStore) InvalidateCapability(ctx context.Context, taskID, capabilityID, evidenceID int64, reason string) ([]int64, error) {
	if s == nil || taskID <= 0 {
		return nil, errors.New("需要有效任务存储上下文")
	}
	reason = strings.TrimSpace(reason)
	if capabilityID <= 0 || evidenceID <= 0 || reason == "" {
		return nil, errors.New("capability_id、evidence_id 和 reason 均必填")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := s.verifyActiveObservedFactTx(ctx, tx, evidenceID); err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, `
UPDATE task_capabilities SET state='stale', updated_at=now()
WHERE id=$1 AND task_id=$2 AND state='active'`, capabilityID, taskID)
	if err != nil {
		return nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, fmt.Errorf("能力 #%d 不属于本任务或已失效", capabilityID)
	}
	rows, err := tx.QueryContext(ctx, `
UPDATE exploration_nodes n
SET state='blocked',
    blocked_reason='capability_stale',
    assessment_state='requires_review',
    content_version=content_version+1,
    updated_at=now()
WHERE n.exploration_id=$1
  AND n.kind='intent'
  AND n.state IN ('open','paused')
  AND EXISTS (
      SELECT 1 FROM intent_capability_deps d
      WHERE d.intent_id=n.id AND d.capability_id=$2
  )
RETURNING n.id`, s.expID, capabilityID)
	if err != nil {
		return nil, err
	}
	var blocked []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			blocked = append(blocked, id)
		}
	}
	rows.Close()
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return blocked, nil
}

// RecordAssertion persists a structured assertion and automatically creates a
// calibration conflict + independent review intent when contradictory active
// assertions exist under the same (context_key, subject, predicate).
func (s *ExplorationStore) RecordAssertion(ctx context.Context, taskID, ownerIntentID int64, in AssertionInput) (*AssertionResult, error) {
	if s == nil || taskID <= 0 {
		return nil, errors.New("需要有效任务存储上下文")
	}
	in.ContextKey = strings.TrimSpace(in.ContextKey)
	in.Subject = strings.TrimSpace(in.Subject)
	in.Predicate = strings.TrimSpace(in.Predicate)
	if in.FactID <= 0 || in.ContextKey == "" || in.Subject == "" || in.Predicate == "" || len(in.Value) == 0 {
		return nil, errors.New("fact_id、context_key、subject、predicate 和 value 均必填")
	}
	if !json.Valid(in.Value) {
		return nil, errors.New("value 必须为合法 JSON 值")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := s.verifyActiveObservedFactTx(ctx, tx, in.FactID); err != nil {
		return nil, err
	}
	rows, err := tx.QueryContext(ctx, `
SELECT a.fact_id
FROM task_assertions a
JOIN exploration_nodes n ON n.id=a.fact_id
WHERE a.task_id=$1 AND a.context_key=$2 AND a.subject=$3 AND a.predicate=$4
  AND COALESCE(n.assessment_state,'active')='active'
  AND a.value <> $5::jsonb
ORDER BY a.id DESC LIMIT 8`,
		taskID, in.ContextKey, in.Subject, in.Predicate, string(jsonbClean(in.Value)))
	if err != nil {
		return nil, err
	}
	var otherFactIDs []int64
	for rows.Next() {
		var fid int64
		if err := rows.Scan(&fid); err == nil && fid != in.FactID {
			otherFactIDs = append(otherFactIDs, fid)
		}
	}
	rows.Close()

	var intentArg any
	if ownerIntentID > 0 {
		intentArg = ownerIntentID
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO task_assertions(task_id, context_key, subject, predicate, value, fact_id, intent_id)
VALUES ($1,$2,$3,$4,$5::jsonb,$6,$7)
ON CONFLICT DO NOTHING`,
		taskID, in.ContextKey, in.Subject, in.Predicate, string(jsonbClean(in.Value)), in.FactID, intentArg); err != nil {
		return nil, err
	}

	out := &AssertionResult{Recorded: true}
	for _, otherID := range otherFactIDs {
		a, b := otherID, in.FactID
		if a > b {
			a, b = b, a
		}
		var conflictID int64
		err := tx.QueryRowContext(ctx, `
INSERT INTO task_conflicts(task_id, fact_a, fact_b)
VALUES ($1,$2,$3)
ON CONFLICT (task_id, fact_a, fact_b) DO NOTHING
RETURNING id`, taskID, a, b).Scan(&conflictID)
		if err == sql.ErrNoRows {
			continue
		}
		if err != nil {
			return nil, err
		}
		summary := fmt.Sprintf("独立校准冲突 #%d：同上下文(%s)事实 #%d 与 #%d 对 %s/%s 结论矛盾。核对原始证据并做最小对照验证，确认后用新 observed 事实调用 correct_fact 修订错误结论。", conflictID, in.ContextKey, a, b, in.Subject, in.Predicate)
		reviewID, err := s.insertAdaptiveIntentTx(ctx, tx, summary, map[string]any{
			"conflict_id":     conflictID,
			"source_fact_ids": []int64{a, b},
			"work_key":        fmt.Sprintf("conflict-%d", conflictID),
		}, in.FactID, 9)
		if err != nil {
			return nil, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE task_conflicts SET review_intent_id=$2 WHERE id=$1`, conflictID, reviewID); err != nil {
			return nil, err
		}
		out.ConflictIDs = append(out.ConflictIDs, conflictID)
		out.ReviewIntentIDs = append(out.ReviewIntentIDs, reviewID)
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return out, nil
}

// CorrectFact supersedes an earlier fact with new independent observed evidence
// and cascades invalidation across derived intents, goals, capabilities, and findings.
func (s *ExplorationStore) CorrectFact(ctx context.Context, taskID, ownerIntentID, factID, evidenceID int64, reason string) (*FactRevisionResult, error) {
	if s == nil || taskID <= 0 {
		return nil, errors.New("需要有效任务存储上下文")
	}
	reason = strings.TrimSpace(reason)
	if factID <= 0 || evidenceID <= 0 || factID == evidenceID || reason == "" {
		return nil, errors.New("需要不同的旧 fact_id、新 evidence_id 以及明确修订原因 reason")
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	if _, err := s.verifyActiveObservedFactTx(ctx, tx, evidenceID); err != nil {
		return nil, err
	}
	var oldPayload []byte
	var oldAssessment string
	err = tx.QueryRowContext(ctx, `
SELECT payload, COALESCE(assessment_state,'active')
FROM exploration_nodes
WHERE id=$1 AND exploration_id=$2 AND kind='fact'
FOR UPDATE`, factID, s.expID).Scan(&oldPayload, &oldAssessment)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("旧事实 #%d 不存在", factID)
	}
	if err != nil {
		return nil, err
	}
	if oldAssessment != "active" {
		return nil, fmt.Errorf("旧事实 #%d 当前状态为 %s，无法重复修订", factID, oldAssessment)
	}
	if ownerIntentID > 0 {
		var selfProduced bool
		_ = tx.QueryRowContext(ctx, `
SELECT EXISTS(SELECT 1 FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND dst_id=$3 AND rel='yields')`,
			s.expID, ownerIntentID, factID).Scan(&selfProduced)
		if selfProduced {
			return nil, errors.New("事实修订需由独立意图/新验证完成，不能在同一意图内自我覆盖")
		}
	}

	// Find all transitive downstream descendants derived from the superseded fact.
	rows, err := tx.QueryContext(ctx, `
WITH RECURSIVE descendants(id) AS (
    SELECT dst_id FROM exploration_edges
    WHERE exploration_id=$1 AND src_id=$2 AND rel IN ('derived_from','proves')
    UNION
    SELECT e.dst_id FROM exploration_edges e
    JOIN descendants d ON d.id=e.src_id
    WHERE e.exploration_id=$1 AND e.rel IN ('derived_from','yields','proves')
)
SELECT n.id
FROM descendants d
JOIN exploration_nodes n ON n.id=d.id
WHERE n.exploration_id=$1 AND n.id <> $3 AND n.id <> $4`,
		s.expID, factID, evidenceID, ownerIntentID)
	if err != nil {
		return nil, err
	}
	var affected []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			affected = append(affected, id)
		}
	}
	rows.Close()

	affectedJSON, _ := json.Marshal(affected)
	var reviewIntentArg any
	if ownerIntentID > 0 {
		reviewIntentArg = ownerIntentID
	}
	if _, err := tx.ExecContext(ctx, `
INSERT INTO fact_revisions(task_id, fact_id, evidence_id, old_payload, reason, review_intent_id, affected_ids)
VALUES ($1,$2,$3,$4::jsonb,$5,$6,$7::jsonb)`,
		taskID, factID, evidenceID, string(oldPayload), reason, reviewIntentArg, string(affectedJSON)); err != nil {
		return nil, err
	}

	if _, err := tx.ExecContext(ctx, `
UPDATE exploration_nodes
SET assessment_state='superseded', content_version=content_version+1, updated_at=now()
WHERE id=$1 AND exploration_id=$2`, factID, s.expID); err != nil {
		return nil, err
	}

	var blockedIntents, reopenedGoals []int64
	if len(affected) > 0 {
		bRows, err := tx.QueryContext(ctx, `
UPDATE exploration_nodes
SET assessment_state='requires_review',
    state=CASE WHEN kind='intent' AND state IN ('open','paused') THEN 'blocked' ELSE state END,
    blocked_reason=CASE WHEN kind='intent' AND state IN ('open','paused') THEN 'evidence_superseded' ELSE blocked_reason END,
    content_version=content_version+1,
    updated_at=now()
WHERE exploration_id=$1 AND id=ANY($2::bigint[])
RETURNING id, kind, state`, s.expID, affected)
		if err != nil {
			return nil, err
		}
		for bRows.Next() {
			var id int64
			var kind, st string
			if bRows.Scan(&id, &kind, &st) == nil && kind == "intent" && st == "blocked" {
				blockedIntents = append(blockedIntents, id)
			}
		}
		bRows.Close()

		// Reopen any goal previously proved using the superseded evidence chain.
		gRows, err := tx.QueryContext(ctx, `
UPDATE exploration_nodes
SET state='open', assessment_state='active', content_version=content_version+1, updated_at=now()
WHERE exploration_id=$1 AND id=ANY($2::bigint[]) AND kind='goal' AND state='met'
RETURNING id`, s.expID, affected)
		if err != nil {
			return nil, err
		}
		for gRows.Next() {
			var id int64
			if gRows.Scan(&id) == nil {
				reopenedGoals = append(reopenedGoals, id)
			}
		}
		gRows.Close()

		// Demote findings tied to affected nodes back to candidate so they get re-verified.
		_, _ = tx.ExecContext(ctx, `
UPDATE findings
SET verification_state='candidate'
WHERE task_id=$1 AND node_id=ANY($2::bigint[]) AND verification_state IN ('evidence_ready','confirmed')`,
			taskID, affected)
	}

	// Mark capabilities backed by the superseded fact as stale.
	_, _ = tx.ExecContext(ctx, `
UPDATE task_capabilities SET state='stale', updated_at=now()
WHERE task_id=$1 AND evidence_id=$2 AND state='active'`, taskID, factID)

	// Mark conflicts involving the superseded fact as resolved.
	_, _ = tx.ExecContext(ctx, `
UPDATE task_conflicts SET state='resolved', resolution_evidence_id=$2, resolution_note=$3
WHERE task_id=$1 AND (fact_a=$4 OR fact_b=$4) AND state='pending'`,
		taskID, evidenceID, reason, factID)

	summary := fmt.Sprintf("事实已修订：旧事实 #%d 被新实测证据 #%d 替代（原因：%s）。调 orchestration_state 核对受影响节点(%d 个)，重开条件仍成立的检查或复核受影响发现。", factID, evidenceID, reason, len(affected))
	reviewID, err := s.insertAdaptiveIntentTx(ctx, tx, summary, map[string]any{
		"corrected_fact_id":       factID,
		"replacement_evidence_id": evidenceID,
		"affected_ids":            affected,
		"work_key":                fmt.Sprintf("fact-correction-%d-%d", factID, evidenceID),
	}, evidenceID, 9)
	if err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &FactRevisionResult{
		Corrected:      true,
		OldFactID:      factID,
		EvidenceID:     evidenceID,
		AffectedIDs:    affected,
		BlockedIntents: blockedIntents,
		ReopenedGoals:  reopenedGoals,
		ReviewIntentID: reviewID,
	}, nil
}

// OrchestrationState returns the task's live capabilities, pending conflicts,
// recent revisions, and nodes flagged for re-review.
func (s *ExplorationStore) OrchestrationState(ctx context.Context, taskID int64) (*OrchestrationStateSnapshot, error) {
	if s == nil || taskID <= 0 {
		return nil, errors.New("需要有效任务存储上下文")
	}
	snap := &OrchestrationStateSnapshot{
		Capabilities:   []TaskCapability{},
		Conflicts:      []map[string]any{},
		Revisions:      []map[string]any{},
		RequiresReview: []map[string]any{},
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT id, task_id, kind, context_key, scope_url, principal, description,
       evidence_id, COALESCE(source_intent_id,0), session_ref, state, revision,
       COALESCE(followup_intent_id,0), created_at, updated_at
FROM task_capabilities
WHERE task_id=$1
ORDER BY id DESC LIMIT 60`, taskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var c TaskCapability
		if err := rows.Scan(&c.ID, &c.TaskID, &c.Kind, &c.ContextKey, &c.ScopeURL, &c.Principal,
			&c.Description, &c.EvidenceID, &c.SourceIntentID, &c.SessionRef, &c.State, &c.Revision,
			&c.FollowupIntentID, &c.CreatedAt, &c.UpdatedAt); err == nil {
			if c.State == "active" {
				snap.ActiveCapabilities++
			} else {
				snap.StaleCapabilities++
			}
			snap.Capabilities = append(snap.Capabilities, c)
		}
	}
	rows.Close()

	cRows, err := s.db.QueryContext(ctx, `
SELECT id, fact_a, fact_b, state, COALESCE(review_intent_id,0), COALESCE(resolution_evidence_id,0), resolution_note
FROM task_conflicts WHERE task_id=$1 ORDER BY id DESC LIMIT 30`, taskID)
	if err == nil {
		for cRows.Next() {
			var id, fa, fb, revID, resEv int64
			var st, note string
			if cRows.Scan(&id, &fa, &fb, &st, &revID, &resEv, &note) == nil {
				if st == "pending" {
					snap.PendingConflicts++
				}
				snap.Conflicts = append(snap.Conflicts, map[string]any{
					"id": id, "fact_a": fa, "fact_b": fb, "state": st,
					"review_intent_id": revID, "resolution_evidence_id": resEv, "resolution_note": note,
				})
			}
		}
		cRows.Close()
	}

	rRows, err := s.db.QueryContext(ctx, `
SELECT id, fact_id, evidence_id, reason, affected_ids, created_at
FROM fact_revisions WHERE task_id=$1 ORDER BY id DESC LIMIT 20`, taskID)
	if err == nil {
		for rRows.Next() {
			var id, fid, eid int64
			var reason string
			var affectedRaw []byte
			var at time.Time
			if rRows.Scan(&id, &fid, &eid, &reason, &affectedRaw, &at) == nil {
				snap.CorrectionsCount++
				var aff []int64
				_ = json.Unmarshal(affectedRaw, &aff)
				snap.Revisions = append(snap.Revisions, map[string]any{
					"id": id, "fact_id": fid, "evidence_id": eid,
					"reason": reason, "affected_ids": aff, "created_at": at,
				})
			}
		}
		rRows.Close()
	}

	nRows, err := s.db.QueryContext(ctx, `
SELECT id, kind, state, assessment_state, COALESCE(blocked_reason,''), content_version
FROM exploration_nodes
WHERE exploration_id=$1 AND COALESCE(assessment_state,'active') <> 'active'
ORDER BY id DESC LIMIT 40`, s.expID)
	if err == nil {
		for nRows.Next() {
			var id int64
			var kind, st, ast, br string
			var ver int
			if nRows.Scan(&id, &kind, &st, &ast, &br, &ver) == nil {
				snap.RequiresReview = append(snap.RequiresReview, map[string]any{
					"id": id, "kind": kind, "state": st, "assessment_state": ast,
					"blocked_reason": br, "content_version": ver,
				})
			}
		}
		nRows.Close()
	}

	return snap, nil
}
