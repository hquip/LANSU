package db

import (
	"context"
	"encoding/json"
)

func (s *ExplorationStore) WorkflowExecutionContext(ctx context.Context) (map[string]any, error) {
	var taskID int64
	var enabled bool
	if err := s.db.QueryRowContext(ctx, `SELECT t.id,COALESCE(r.workflow_enabled,false) FROM tasks t LEFT JOIN agent_task_runs r ON r.task_id=t.id WHERE t.exploration_id=$1`, s.expID).Scan(&taskID, &enabled); err != nil {
		return nil, err
	}
	if !enabled {
		return nil, nil
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id,kind,state,resource_id,input_evidence_version,input_verification_version,COALESCE(result#>>'{docx,workspace_path}',''),COALESCE(result#>>'{docx,sha256}',''),COALESCE(result#>>'{markdown,path}','') FROM agent_task_steps WHERE task_id=$1 ORDER BY id DESC LIMIT 20`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	steps := []map[string]any{}
	for rows.Next() {
		var id, resource, evidence, verification int64
		var kind, state, path, hash, markdown string
		if err = rows.Scan(&id, &kind, &state, &resource, &evidence, &verification, &path, &hash, &markdown); err != nil {
			return nil, err
		}
		steps = append(steps, map[string]any{"id": id, "kind": kind, "state": state, "resource_id": resource, "evidence_version": evidence, "verification_version": verification, "docx_path": path, "docx_sha256": hash, "markdown_path": markdown})
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	// Keep the compact structure serializable and bounded; no report or model
	// text enters the planner just to establish stage ownership.
	body, _ := json.Marshal(steps)
	return map[string]any{"steps": json.RawMessage(body), "owner": "controller", "rule": "报告和独立任务验收由Auto的专用步骤推进。已完成的报告有真实路径/哈希时，执行槽不再生成同一报告，也不为读取Auto最终accepted创建后继意图。执行成果齐全后正常结束，Auto继续原始契约验收。"}, nil
}
