package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

const MaxOutstandingDelegations = 16

type DelegationBudget struct {
	Scope             string  `json:"scope"`
	Limit             int     `json:"limit"`
	TotalCreated      int     `json:"total_created"`
	Outstanding       int     `json:"outstanding"`
	Available         int     `json:"available"`
	ActiveIDs         []int64 `json:"active_ids"`
	AwaitingResultIDs []int64 `json:"awaiting_result_ids"`
}

type DelegationCapacityError struct{ Budget DelegationBudget }

func (e *DelegationCapacityError) Error() string {
	return fmt.Sprintf("同时未结清的委派已达 %d/%d；先收取已结束委派的结果，或等待现有执行结束再收取。已完成并收取的委派不再占名额", e.Budget.Outstanding, e.Budget.Limit)
}

func scanDelegationBudget(rows *sql.Rows) (DelegationBudget, error) {
	defer rows.Close()
	budget := DelegationBudget{Scope: "current_run", Limit: MaxOutstandingDelegations, ActiveIDs: []int64{}, AwaitingResultIDs: []int64{}}
	for rows.Next() {
		var id int64
		var state string
		var delivered bool
		if err := rows.Scan(&id, &state, &delivered); err != nil {
			return budget, err
		}
		budget.TotalCreated++
		if state == "queued" || state == "running" {
			budget.ActiveIDs = append(budget.ActiveIDs, id)
			budget.Outstanding++
		} else if !delivered {
			budget.AwaitingResultIDs = append(budget.AwaitingResultIDs, id)
			budget.Outstanding++
		}
	}
	budget.Available = max(0, budget.Limit-budget.Outstanding)
	return budget, rows.Err()
}

func (d *DB) AgentDelegationBudget(root int64, runID string) (DelegationBudget, error) {
	rows, err := d.Query(`SELECT id,state,delivered FROM agent_delegations WHERE root_conversation_id=$1 AND root_run_id=$2 ORDER BY id`, root, runID)
	if err != nil {
		return DelegationBudget{}, err
	}
	return scanDelegationBudget(rows)
}

// AgentDelegation is an auditable, single child turn. Executor is a snapshot:
// changing a role's default later cannot change an already submitted job.
type AgentDelegation struct {
	RequestedByIntentID  *int64          `json:"requested_by_intent_id,omitempty"`
	RequestedByAgent     string          `json:"requested_by_agent,omitempty"`
	ExecutorCollected    bool            `json:"executor_collected"`
	Reused               bool            `json:"reused,omitempty"`
	AnalysisTaskID       *int64          `json:"analysis_task_id,omitempty"`
	ID                   int64           `json:"id"`
	ParentConversationID int64           `json:"parent_conversation_id"`
	RootConversationID   int64           `json:"root_conversation_id"`
	RootRunID            string          `json:"root_run_id"`
	ChildConversationID  int64           `json:"child_conversation_id"`
	AgentKey             string          `json:"agent_key"`
	AgentName            string          `json:"agent_name"`
	Executor             string          `json:"executor"`
	Instruction          string          `json:"instruction"`
	State                string          `json:"state"`
	Result               string          `json:"result"`
	Error                string          `json:"error"`
	InputFiles           []string        `json:"input_files"`
	OutputFiles          []string        `json:"output_files"`
	Artifacts            json.RawMessage `json:"artifacts"`
	Depth                int             `json:"depth"`
	Delivered            bool            `json:"delivered"`
	CreatedAt            string          `json:"created_at"`
	UpdatedAt            string          `json:"updated_at"`
}

const delegationCols = `d.id,d.parent_conversation_id,d.root_conversation_id,d.root_run_id,d.child_conversation_id,d.agent_key,a.name,d.executor,d.instruction,d.state,d.result,d.error,d.input_files,d.output_files,d.artifacts,d.depth,d.delivered,d.created_at::text,d.updated_at::text,d.analysis_task_id,d.requested_by_intent_id,d.requested_by_agent,d.executor_collected`

func scanDelegation(row interface{ Scan(...any) error }) (*AgentDelegation, error) {
	var d AgentDelegation
	var input, output []byte
	err := row.Scan(&d.ID, &d.ParentConversationID, &d.RootConversationID, &d.RootRunID, &d.ChildConversationID, &d.AgentKey, &d.AgentName, &d.Executor, &d.Instruction, &d.State, &d.Result, &d.Error, &input, &output, &d.Artifacts, &d.Depth, &d.Delivered, &d.CreatedAt, &d.UpdatedAt, &d.AnalysisTaskID, &d.RequestedByIntentID, &d.RequestedByAgent, &d.ExecutorCollected)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal(input, &d.InputFiles)
	_ = json.Unmarshal(output, &d.OutputFiles)
	return &d, nil
}
func (d *DB) AgentDelegation(id int64) (*AgentDelegation, error) {
	return scanDelegation(d.QueryRow(`SELECT `+delegationCols+` FROM agent_delegations d JOIN agents a ON a.key=d.agent_key WHERE d.id=$1`, id))
}
func (d *DB) DelegationForChild(id int64) (*AgentDelegation, error) {
	return scanDelegation(d.QueryRow(`SELECT `+delegationCols+` FROM agent_delegations d JOIN agents a ON a.key=d.agent_key WHERE d.child_conversation_id=$1`, id))
}
func (d *DB) ListAgentDelegations(parent int64, runID ...string) ([]AgentDelegation, error) {
	filter := ""
	if len(runID) > 0 {
		filter = runID[0]
	}
	rows, err := d.Query(`SELECT `+delegationCols+` FROM agent_delegations d JOIN agents a ON a.key=d.agent_key WHERE d.parent_conversation_id=$1 AND ($2='' OR d.root_run_id=$2) ORDER BY d.id`, parent, filter)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AgentDelegation{}
	for rows.Next() {
		row, err := scanDelegation(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *row)
	}
	return out, rows.Err()
}

type DelegationRequest struct {
	Key, Fingerprint                    string
	SharedFingerprint                   string
	NewAnalysisRound                    bool
	AnalysisTaskID, RequestedByIntentID *int64
	RequestedByAgent                    string
}

func (d *DB) CreateAgentDelegation(ctx context.Context, parent, root int64, runID string, depth int, agentKey, executor, instruction string, inputs, outputs []string, requests ...DelegationRequest) (*AgentDelegation, error) {
	if depth != 1 {
		return nil, fmt.Errorf("当前协作只允许总控委派一层执行 Agent，子任务不能继续委派")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('agent-delegation:'||$1::bigint::text,0))`, root); err != nil {
		return nil, err
	}
	var request DelegationRequest
	if len(requests) > 0 {
		request = requests[0]
	}
	if len(request.Key) > 120 || request.Key != "" && len(request.Fingerprint) != 64 {
		return nil, errors.New("invalid delegation request key")
	}
	if request.SharedFingerprint != "" && (len(request.SharedFingerprint) != 64 || request.AnalysisTaskID == nil || (agentKey != "js_analyst" && agentKey != "component_analyst")) {
		return nil, errors.New("invalid shared analysis request")
	}
	if request.Key != "" {
		var existing int64
		var fingerprint string
		err = tx.QueryRowContext(ctx, `SELECT id,request_fingerprint FROM agent_delegations WHERE parent_conversation_id=$1 AND request_key=$2 UNION ALL SELECT delegation_id,fingerprint FROM analysis_request_aliases WHERE parent_conversation_id=$1 AND request_key=$2 LIMIT 1`, parent, request.Key).Scan(&existing, &fingerprint)
		if err == nil {
			if fingerprint != request.Fingerprint {
				return nil, errors.New("request_key 已用于不同委派内容，请使用新的标识")
			}
			if request.SharedFingerprint != "" {
				if err = addAnalysisRecipient(ctx, tx, existing, request); err != nil {
					return nil, err
				}
			}
			if err = tx.Commit(); err != nil {
				return nil, err
			}
			job, e := d.AgentDelegation(existing)
			if job != nil {
				job.Reused = true
			}
			return job, e
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, err
		}
	}
	if request.SharedFingerprint != "" && !request.NewAnalysisRound {
		if len(request.SharedFingerprint) != 64 || request.AnalysisTaskID == nil || (agentKey != "js_analyst" && agentKey != "component_analyst") {
			return nil, fmt.Errorf("invalid shared analysis request")
		}
		var existing int64
		err = tx.QueryRowContext(ctx, `SELECT id FROM agent_delegations WHERE parent_conversation_id=$1 AND analysis_task_id=$2 AND agent_key=$3 AND executor=$4 AND shared_analysis_fingerprint=$5 AND state IN('queued','running','completed') ORDER BY id DESC LIMIT 1`, parent, *request.AnalysisTaskID, agentKey, executor, request.SharedFingerprint).Scan(&existing)
		if err == nil {
			if err = addAnalysisRecipient(ctx, tx, existing, request); err != nil {
				return nil, err
			}
			if request.Key != "" {
				if _, err = tx.ExecContext(ctx, `INSERT INTO analysis_request_aliases(parent_conversation_id,request_key,fingerprint,delegation_id) VALUES($1,$2,$3,$4)`, parent, request.Key, request.Fingerprint, existing); err != nil {
					return nil, err
				}
			}
			if err = tx.Commit(); err != nil {
				return nil, err
			}
			job, e := d.AgentDelegation(existing)
			if job != nil {
				job.Reused = true
			}
			return job, e
		}
		if err != sql.ErrNoRows {
			return nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, `SELECT id,state,delivered FROM agent_delegations WHERE root_conversation_id=$1 AND root_run_id=$2 ORDER BY id`, root, runID)
	if err != nil {
		return nil, err
	}
	budget, err := scanDelegationBudget(rows)
	if err != nil {
		return nil, err
	}
	if budget.Outstanding >= budget.Limit {
		return nil, &DelegationCapacityError{Budget: budget}
	}
	var target string
	var enabled, delegatable bool
	if err = tx.QueryRowContext(ctx, `SELECT name,enabled,delegatable FROM agents WHERE key=$1 FOR SHARE`, agentKey).Scan(&target, &enabled, &delegatable); err != nil || !enabled || !delegatable {
		return nil, fmt.Errorf("目标 Agent 未启用或不允许委派")
	}
	if agentKey == C2AgentKey {
		if err = requireC2GateTx(ctx, tx); err != nil {
			return nil, err
		}
	}
	// Lock the project before locking the parent conversation. Folder deletion
	// takes the same locks when it clears existing assignments.
	var projectID sql.NullInt64
	err = tx.QueryRowContext(ctx, `SELECT p.id FROM conversation_projects p
JOIN conversations c ON c.project_id=p.id WHERE c.id=$1 FOR KEY SHARE OF p`, parent).Scan(&projectID)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	var profile sql.NullInt64
	if err = tx.QueryRowContext(ctx, `SELECT llm_profile_id FROM conversations WHERE id=$1 FOR SHARE`, parent).Scan(&profile); err != nil {
		return nil, err
	}
	var child int64
	if err = tx.QueryRowContext(ctx, `INSERT INTO conversations(agent_key,title,project_id) VALUES($1,$2,$3) RETURNING id`, agentKey, "委派 · "+target, projectID).Scan(&child); err != nil {
		return nil, err
	}
	if profile.Valid {
		if err = lockLLMProfileForReference(tx, &profile.Int64); err != nil {
			return nil, err
		}
		if _, err = tx.ExecContext(ctx, `UPDATE conversations SET llm_profile_id=$2 WHERE id=$1`, child, profile.Int64); err != nil {
			return nil, err
		}
	}
	if inputs == nil {
		inputs = []string{}
	}
	if outputs == nil {
		outputs = []string{}
	}
	in, _ := json.Marshal(inputs)
	out, _ := json.Marshal(outputs)
	var id int64
	err = tx.QueryRowContext(ctx, `INSERT INTO agent_delegations(parent_conversation_id,root_conversation_id,root_run_id,child_conversation_id,agent_key,executor,instruction,input_files,output_files,depth,request_key,request_fingerprint,analysis_task_id,requested_by_intent_id,requested_by_agent) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15) RETURNING id`, parent, root, runID, child, agentKey, executor, instruction, in, out, depth, request.Key, request.Fingerprint, request.AnalysisTaskID, request.RequestedByIntentID, request.RequestedByAgent).Scan(&id)
	if err != nil {
		return nil, err
	}
	if request.SharedFingerprint != "" {
		if _, err = tx.ExecContext(ctx, `UPDATE agent_delegations SET shared_analysis_fingerprint=$2 WHERE id=$1`, id, request.SharedFingerprint); err != nil {
			return nil, err
		}
		if err = addAnalysisRecipient(ctx, tx, id, request); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	return d.AgentDelegation(id)
}
func (d *DB) FinishAgentDelegation(id int64, state, result, reason string, artifacts json.RawMessage) error {
	return d.FinishAgentDelegationContext(context.Background(), id, state, result, reason, artifacts)
}
func (d *DB) FinishAgentDelegationContext(ctx context.Context, id int64, state, result, reason string, artifacts json.RawMessage) error {
	if artifacts == nil {
		artifacts = json.RawMessage(`[]`)
	}
	_, err := d.ExecContext(ctx, `UPDATE agent_delegations SET state=$2,result=$3,error=$4,artifacts=$5,updated_at=now() WHERE id=$1 AND state IN('queued','running')`, id, state, result, reason, artifacts)
	return err
}
func (d *DB) StartAgentDelegation(id int64) error {
	return d.StartAgentDelegationContext(context.Background(), id)
}
func (d *DB) StartAgentDelegationContext(ctx context.Context, id int64) error {
	_, err := d.ExecContext(ctx, `UPDATE agent_delegations SET state='running',updated_at=now() WHERE id=$1 AND state='queued'`, id)
	return err
}
func (d *DB) DeliverAgentDelegation(id int64) error {
	_, err := d.Exec(`UPDATE agent_delegations SET delivered=true,updated_at=now() WHERE id=$1 AND state NOT IN('queued','running')`, id)
	return err
}
func (d *DB) RecoverAgentDelegations() error {
	_, err := d.Exec(`UPDATE agent_delegations SET state='interrupted',error='服务重启中断；保留执行记录，未自动重跑',updated_at=now() WHERE state IN('queued','running')`)
	return err
}

// DelegationParentByChildID maps each delegated child_conversation_id to its
// parent_conversation_id so conversation listings can collapse delegated
// sub-conversations out of user folders by default.
func (d *DB) DelegationParentByChildID(ctx context.Context) (map[int64]int64, error) {
	rows, err := d.QueryContext(ctx, `SELECT child_conversation_id, parent_conversation_id FROM agent_delegations`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]int64)
	for rows.Next() {
		var childID, parentID int64
		if err := rows.Scan(&childID, &parentID); err != nil {
			return nil, err
		}
		out[childID] = parentID
	}
	return out, rows.Err()
}
func (d *DB) SetConversationDelegationExecutor(id int64, executor string) error {
	if executor != "agent" && executor != "native" && executor != "claude_sdk" {
		return fmt.Errorf("未知下游执行器")
	}
	_, err := d.Exec(`UPDATE conversations SET delegation_executor=$2 WHERE id=$1`, id, executor)
	return err
}
func (d *DB) SetAgentDelegatable(key string, enabled bool) error {
	_, err := d.Exec(`UPDATE agents SET delegatable=$2 WHERE key=$1`, key, enabled)
	return err
}
