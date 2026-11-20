package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"lansu/agent"
	"lansu/db"
)

func (s *Server) runReportTaskStep(ctx context.Context, step *db.TaskStep, row *db.AgentTaskRun, task *Task) (any, error) {
	f, err := s.m.pg.GetFinding(step.ResourceID)
	if err != nil || f == nil || f.TaskID == nil || *f.TaskID != step.TaskID {
		return nil, errors.New("报告漏洞不属于本任务")
	}
	if f.VerificationState != "confirmed" || f.NodeID == nil {
		return nil, errors.New("漏洞尚未独立确认；先完成真实验证与证据复核")
	}
	if f.EvidenceVersion != step.InputEvidenceVersion || f.VerificationVersion != step.InputVerificationVersion {
		return nil, errors.New("报告排队期间证据或复核版本已更新，请按当前版本发起新轮次")
	}
	actor, err := s.m.pg.GetAgentByKey("reporter")
	if err != nil || actor == nil || !actor.Enabled || s.resolveChatAgent(&db.Conversation{AgentKey: "reporter"}) == nil {
		return nil, errors.New("报告Agent或模型未就绪")
	}
	conversation, err := s.m.pg.CreateConversation("reporter", fmt.Sprintf("任务流程 #%d · 漏洞报告 #%d", step.ID, f.ID), nil)
	if err != nil {
		return nil, err
	}
	if err = s.m.pg.SetFindingReportConversationID(f.ID, conversation.ID); err != nil {
		return nil, err
	}
	_, _ = s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET conversation_id=$2,updated_at=now() WHERE id=$1`, step.ID, conversation.ID)
	prompt := manualFindingReportMessage(f, step.TaskID) + "\n【同任务流程交付】只使用已保存证据，不新增目标请求。保存当前版本Markdown报告后调用 export_finding_docx 导出真实文件。不能只给计划或把排队当交付。\n" + step.Notes
	images := []string{}
	workspace := filepath.Join(s.m.dir, "tasks", task.ID)
	_ = filepath.WalkDir(workspace, func(path string, entry os.DirEntry, e error) error {
		if e != nil || len(images) >= 64 {
			return filepath.SkipDir
		}
		if entry.IsDir() {
			if path != workspace && (entry.Name() == ".git" || entry.Name() == "node_modules") {
				return filepath.SkipDir
			}
			return nil
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".png" || ext == ".jpg" || ext == ".jpeg" {
			rel, e := filepath.Rel(workspace, path)
			if e == nil {
				images = append(images, filepath.ToSlash(rel))
			}
		}
		return nil
	})
	if len(images) > 0 {
		listing, _ := json.Marshal(images)
		prompt += "\n本次文件工具的工作目录就是原任务目录。已保存的真实图片相对路径：" + string(listing) + "。按原始内容选择图片，在对应POC步骤内直接使用Markdown图片引用；不要猜宿主路径，不省略图片来绕过导出检查。"
	}
	ctx = agent.WithBusinessRun(ctx, agent.BusinessRun{Mode: "report", TaskID: step.TaskID, FindingID: f.ID, StepID: step.ID})
	if _, err = s.runScopedBusinessConversation(ctx, conversation, prompt, task); err != nil {
		return nil, errors.New("报告执行未成功结束，查看关联会话")
	}
	f, err = s.m.pg.GetFinding(f.ID)
	if err != nil || f == nil || f.VerificationState != "confirmed" || f.EvidenceVersion != step.InputEvidenceVersion || f.VerificationVersion != step.InputVerificationVersion || strings.TrimSpace(f.Report) == "" || f.ReportEvidenceVersion != f.EvidenceVersion {
		return nil, errors.New("未保存与当前证据版本一致的报告")
	}
	// The export validates the same confirmed finding/version and local image
	// ownership. It also covers a model that saved Markdown but omitted export.
	exportCtx := agent.WithRunInfo(ctx, agent.RunInfo{TaskID: step.TaskID, ExplorationID: task.ExpID})
	word, err := s.exportFindingWord(exportCtx, step.TaskID, f.ID)
	if err != nil {
		return nil, err
	}
	relative := filepath.Join("deliverables", fmt.Sprintf("finding-%d-v%d.md", f.ID, f.EvidenceVersion))
	dir := filepath.Join(s.m.dir, "tasks", task.ID)
	if err = os.MkdirAll(filepath.Join(dir, "deliverables"), 0700); err != nil {
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(dir, relative), []byte(f.Report), 0600); err != nil {
		return nil, err
	}
	return map[string]any{"finding_id": f.ID, "conversation_id": conversation.ID, "evidence_version": f.EvidenceVersion, "markdown": map[string]any{"path": filepath.ToSlash(filepath.Join("tasks", task.ID, relative)), "sha256": fmt.Sprintf("%x", sha256.Sum256([]byte(f.Report)))}, "docx": word, "submitted": false}, nil
}

// A concise task summary is always available without requiring a model/export
// round trip. Rich verified-finding reports are explicit reporter steps.
func (s *Server) writeTaskSummary(ctx context.Context, row *db.AgentTaskRun, task *Task, workflow any) (map[string]any, error) {
	body, err := s.renderTaskSummary(ctx, row, task, workflow)
	if err != nil {
		return nil, err
	}
	relative := filepath.Join("tasks", task.ID, "deliverables", "task-summary.md")
	path := filepath.Join(s.m.dir, relative)
	if old, err := os.ReadFile(path); err != nil || string(old) != string(body) {
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return nil, err
		}
		if err = os.WriteFile(path, body, 0600); err != nil {
			return nil, err
		}
	}
	return map[string]any{"path": filepath.ToSlash(relative), "sha256": fmt.Sprintf("%x", sha256.Sum256(body)), "format": "markdown"}, nil
}

func (s *Server) renderTaskSummary(ctx context.Context, row *db.AgentTaskRun, task *Task, workflow any) ([]byte, error) {
	var findings []struct {
		ID          int64 `json:"id"`
		Name, State string
		Severity    string
	}
	rows, err := s.m.pg.QueryContext(ctx, `SELECT id,COALESCE(name,''),verification_state,COALESCE(severity,'') FROM findings WHERE task_id=$1 ORDER BY id`, row.TaskID)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var f struct {
			ID          int64 `json:"id"`
			Name, State string
			Severity    string
		}
		if err = rows.Scan(&f.ID, &f.Name, &f.State, &f.Severity); err != nil {
			rows.Close()
			return nil, err
		}
		findings = append(findings, f)
	}
	if err := rows.Close(); err != nil {
		return nil, err
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	state := task.lifecycleSnapshot()
	var b strings.Builder
	fmt.Fprintf(&b, "# 任务 #%d 总结\n\n状态：%s；验收：%s。\n\n", row.TaskID, s.resolvedTaskStatus(task), row.ReviewVerdict)
	for _, f := range findings {
		fmt.Fprintf(&b, "- 漏洞/线索 #%d：%s；评级 %s；验证状态 %s。\n", f.ID, strings.ReplaceAll(f.Name, "\n", " "), f.Severity, f.State)
	}
	if len(findings) == 0 {
		b.WriteString("当前没有已登记漏洞；这不代表已覆盖所有功能或不存在问题。\n")
	}
	if state.Paused || isTerminalStatus(state.Status) {
		b.WriteString("\n执行已暂停或停止，按实际验收与流程状态判断是否完成。\n")
	}
	data, _ := json.MarshalIndent(workflow, "", "  ")
	b.WriteString("\n## 流程状态与交付引用\n\n```json\n")
	b.Write(data)
	b.WriteString("\n```\n")
	return []byte(b.String()), nil
}
