package server

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"lansu/agent"
	"lansu/db"
	"xbai/scope"
)

func TestTaskReviewContextScopesReceiptsFilesAndSnapshotChanges(t *testing.T) {
	s, c, row, task, ctx, _ := workflowFixture(t)
	_, frame, err := s.delegationCaller(ctx)
	if err != nil {
		t.Fatal(err)
	}
	job, err := s.m.pg.CreateAgentDelegation(ctx, c.ID, c.ID, frame.RunID, 1, "review_assistant", "native", "Owned readonly manifest fixture", nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.StartAgentDelegation(job.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.m.pg.Exec(`UPDATE agent_task_runs SET review_delegation_id=$2 WHERE task_id=$1`, row.TaskID, job.ID); err != nil {
		t.Fatal(err)
	}
	child, _ := s.m.pg.GetConversation(job.ChildConversationID)
	review := agent.WithTaskEvidenceReview(s.prepareDelegationContext(ctx, child), row.TaskID)
	root := filepath.Join(s.m.dir, "tasks", task.ID)
	if err = os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "evidence.png"), []byte("Owned image metadata fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	step, _, err := s.m.pg.CreateTaskStep(ctx, stepInput(row, "manifest-report", "report"))
	if err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(root, "report.md"), []byte(strings.Repeat("真实产物内容", 2000)), 0600); err != nil {
		t.Fatal(err)
	}
	if err = s.m.pg.FinishTaskStep(ctx, step.ID, "completed", map[string]any{"markdown": map[string]any{"path": "tasks/" + task.ID + "/report.md"}, "docx": map[string]any{"workspace_path": "../../dist/jwt.key"}}); err != nil {
		t.Fatal(err)
	}
	_, _ = s.m.pg.Exec(`UPDATE agent_task_steps SET auto_collected=true WHERE id=$1`, step.ID)
	tool := s.taskReviewContextTool()
	if _, err = tool.Call(ctx, `{}`, scope.Scope{}); err == nil {
		t.Fatal("unbound root obtained reviewer files")
	}
	if _, err = tool.Call(agent.WithTaskEvidenceReview(review, row.TaskID+999), `{}`, scope.Scope{}); err == nil {
		t.Fatal("foreign task accepted")
	}
	output, err := tool.Call(review, `{}`, scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var page struct {
		Content  string `json:"content"`
		Snapshot string `json:"snapshot_sha256"`
		Complete bool   `json:"complete"`
	}
	if err = json.Unmarshal([]byte(output), &page); err != nil || !page.Complete {
		t.Fatal("manifest unreadable", err)
	}
	if strings.Contains(page.Content, "jwt.key") || !strings.Contains(page.Content, `"auto_collected":true`) || !strings.Contains(page.Content, "evidence.png") {
		t.Fatal("manifest omitted receipts/files or escaped task scope")
	}
	args, _ := json.Marshal(map[string]any{"part": "artifact", "artifact_index": 0, "length": 128, "snapshot_sha256": page.Snapshot})
	output, err = tool.Call(review, string(args), scope.Scope{})
	if err != nil {
		t.Fatal(err)
	}
	var text struct {
		Content  string `json:"content"`
		Complete bool   `json:"complete"`
		Next     int    `json:"next_offset"`
	}
	_ = json.Unmarshal([]byte(output), &text)
	if text.Complete || text.Next <= 0 || !strings.Contains(text.Content, "真实产物") {
		t.Fatal("actual UTF-8 artifact pagination failed")
	}
	if err = os.WriteFile(filepath.Join(root, "report.md"), []byte("Updated owned evidence"), 0600); err != nil {
		t.Fatal(err)
	}
	output, err = tool.Call(review, string(args), scope.Scope{})
	if err != nil || !strings.Contains(output, `"changed":true`) {
		t.Fatal("changed artifact snapshot not detected", err)
	}
	goal, err := task.Store.AddGoal(map[string]any{"text": "Verify the owned report artifact"}, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.SetNodeState(goal, "met")
	_, _ = s.m.pg.Exec(`UPDATE agent_task_runs SET capture_required=false WHERE task_id=$1`, row.TaskID)
	if err = s.m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatal(err)
	}
	s.engine.emitActivity(task, db.Activity{Kind: "tool_result", Tool: "owned_fixture", Summary: "Owned artifact check", Detail: "Owned artifact check"})
	var evidenceID int64
	_ = s.m.pg.QueryRow(`SELECT max(id) FROM activity WHERE exploration_id=$1 AND kind='tool_result' AND NOT is_error`, task.ExpID).Scan(&evidenceID)
	if err = os.Remove(filepath.Join(root, "report.md")); err != nil {
		t.Fatal(err)
	}
	if err = s.recordAgentTaskReview(review, "accepted", "Owned fixture", []int64{evidenceID}); err == nil || !strings.Contains(err.Error(), "文件缺失或校验不一致") {
		t.Fatal("invalid delivered artifact passed acceptance", err)
	}
}
