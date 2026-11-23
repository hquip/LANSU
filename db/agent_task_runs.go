package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

type AgentTaskInput struct {
	WorkflowEnabled                       bool
	ExecutorAnalysisEnabled               bool
	ConversationID                        int64
	RootRunID, RequestKey, ExecutionAgent string
	Acceptance                            []string
	CaptureRequired                       bool
}

func IsTaskExecutionAgent(key string) bool {
	switch key {
	case "worker", "pentest", "js_analyst", "component_analyst",
		"auth_logic_tester", "injection_tester", "client_xss_tester":
		return true
	}
	return false
}

type AgentTaskRun struct {
	WorkflowEnabled         bool      `json:"workflow_enabled"`
	ExecutorAnalysisEnabled bool      `json:"executor_analysis_enabled"`
	TaskID                  int64     `json:"task_id"`
	ConversationID          int64     `json:"conversation_id"`
	RootRunID               string    `json:"root_run_id"`
	RequestKey              string    `json:"request_key"`
	ExecutionAgent          string    `json:"execution_agent"`
	Acceptance              []string  `json:"acceptance"`
	CaptureRequired         bool      `json:"capture_required"`
	CaptureBindingID        string    `json:"capture_binding_id"`
	ReviewVerdict           string    `json:"review_verdict"`
	ReviewNote              string    `json:"review_note"`
	ReviewDelegationID      *int64    `json:"review_delegation_id,omitempty"`
	EvidenceIDs             []int64   `json:"evidence_ids"`
	Collected               bool      `json:"collected"`
	CreatedAt               time.Time `json:"created_at"`
}

func (v *AgentTaskInput) Validate() error {
	if v == nil {
		return nil
	}
	if v.ConversationID <= 0 || v.RootRunID == "" || strings.TrimSpace(v.RequestKey) == "" || len(v.RequestKey) > 120 || !IsTaskExecutionAgent(v.ExecutionAgent) || len(v.Acceptance) == 0 || len(v.Acceptance) > 12 {
		return errors.New("invalid managed task ownership or acceptance")
	}
	for _, criterion := range v.Acceptance {
		if strings.TrimSpace(criterion) == "" || len(criterion) > 4000 {
			return errors.New("invalid managed task acceptance criterion")
		}
	}
	return nil
}

const agentTaskCols = `task_id,COALESCE(conversation_id,0),root_run_id,request_key,execution_agent,acceptance,capture_required,capture_binding_id,review_verdict,review_note,review_delegation_id,evidence_ids,collected,created_at,executor_analysis_enabled,workflow_enabled`

func scanAgentTask(row interface{ Scan(...any) error }) (*AgentTaskRun, error) {
	var r AgentTaskRun
	var acceptance, evidence []byte
	err := row.Scan(&r.TaskID, &r.ConversationID, &r.RootRunID, &r.RequestKey, &r.ExecutionAgent, &acceptance, &r.CaptureRequired, &r.CaptureBindingID, &r.ReviewVerdict, &r.ReviewNote, &r.ReviewDelegationID, &evidence, &r.Collected, &r.CreatedAt, &r.ExecutorAnalysisEnabled, &r.WorkflowEnabled)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if json.Unmarshal(acceptance, &r.Acceptance) != nil || json.Unmarshal(evidence, &r.EvidenceIDs) != nil {
		return nil, errors.New("invalid managed task record")
	}
	return &r, nil
}
func (d *DB) AgentTaskRun(id int64) (*AgentTaskRun, error) {
	return scanAgentTask(d.QueryRow(`SELECT `+agentTaskCols+` FROM agent_task_runs WHERE task_id=$1`, id))
}
func (d *DB) AgentTaskByRequest(owner int64, key string) (*AgentTaskRun, error) {
	return scanAgentTask(d.QueryRow(`SELECT `+agentTaskCols+` FROM agent_task_runs WHERE conversation_id=$1 AND request_key=$2`, owner, key))
}
func (d *DB) AgentTaskRuns(owner int64) ([]AgentTaskRun, error) {
	rows, err := d.Query(`SELECT `+agentTaskCols+` FROM agent_task_runs WHERE conversation_id=$1 ORDER BY task_id`, owner)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []AgentTaskRun{}
	for rows.Next() {
		r, err := scanAgentTask(rows)
		if err != nil {
			return nil, err
		}
		result = append(result, *r)
	}
	return result, rows.Err()
}
