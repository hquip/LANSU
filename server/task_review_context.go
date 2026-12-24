package server

import (
	"archive/zip"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"lansu/agent"
	"lansu/db"
	actool "xbai/tool"
)

type taskReviewArtifact struct {
	Scope           string `json:"scope"`
	Path            string `json:"path"`
	Size            int64  `json:"size"`
	SHA256          string `json:"sha256,omitempty"`
	ExpectedSHA256  string `json:"expected_sha256,omitempty"`
	IntegrityStatus string `json:"integrity_status"`
	Exists          bool   `json:"exists"`
	MatchesExpected bool   `json:"matches_expected"`
	DOCXValid       *bool  `json:"docx_valid,omitempty"`
	EmbeddedImages  int    `json:"embedded_images,omitempty"`
}

func (s *Server) reviewArtifactRoot(row *db.AgentTaskRun, scope string) string {
	if scope == "controller" {
		return filepath.Join(s.m.dir, "sessions", s.convBusyKey(row.ConversationID))
	}
	return filepath.Join(s.m.dir, "tasks", fmt.Sprint(row.TaskID))
}

func (s *Server) taskReviewManifest(ctx context.Context, row *db.AgentTaskRun, task *Task) (map[string]any, []taskReviewArtifact, error) {
	artifacts := []taskReviewArtifact{}
	seen := map[string]bool{}
	add := func(scope, path, expectedSHA string, expectedSize int64) {
		path = filepath.ToSlash(path)
		if scope == "task" {
			path = strings.TrimPrefix(path, "tasks/"+task.ID+"/")
		}
		if seen[scope+":"+path] {
			return
		}
		seen[scope+":"+path] = true
		if !filepath.IsLocal(filepath.FromSlash(path)) {
			artifacts = append(artifacts, taskReviewArtifact{Scope: scope, Path: "[invalid declared path]"})
			return
		}
		item := taskReviewArtifact{Scope: scope, Path: path, ExpectedSHA256: expectedSHA, IntegrityStatus: "unavailable"}
		root, err := os.OpenRoot(s.reviewArtifactRoot(row, scope))
		if err == nil {
			defer root.Close()
			file, e := root.Open(path)
			if e == nil {
				defer file.Close()
				if info, e := file.Stat(); e == nil && info.Mode().IsRegular() {
					item.Exists = true
					item.Size = info.Size()
					h := sha256.New()
					if _, e = io.Copy(h, file); e == nil {
						item.SHA256 = fmt.Sprintf("%x", h.Sum(nil))
					}
					item.IntegrityStatus = "verified"
					if expectedSize >= 0 && item.Size != expectedSize || expectedSHA != "" && !strings.EqualFold(item.SHA256, expectedSHA) {
						item.IntegrityStatus = "mismatch"
					} else if expectedSHA == "" {
						// Legacy deliveries and incidental screenshots have no
						// receipt hash. Expose that limit instead of claiming equality.
						item.IntegrityStatus = "unrecorded"
					}
					item.MatchesExpected = item.IntegrityStatus == "verified"
					if strings.EqualFold(filepath.Ext(path), ".docx") {
						archive, e := zip.NewReader(file, item.Size)
						valid := e == nil
						if valid {
							for _, entry := range archive.File {
								if strings.HasPrefix(entry.Name, "word/media/") {
									item.EmbeddedImages++
								}
							}
						}
						item.DOCXValid = &valid
					}
				}
			}
		}
		if !item.Exists || item.SHA256 == "" {
			item.MatchesExpected = false
			item.IntegrityStatus = "unavailable"
		}
		artifacts = append(artifacts, item)
	}
	jobs, err := s.m.pg.ListAgentDelegations(row.ConversationID)
	if err != nil {
		return nil, nil, err
	}
	analyses := []map[string]any{}
	for _, job := range jobs {
		if job.AnalysisTaskID == nil || *job.AnalysisTaskID != row.TaskID {
			continue
		}
		analyses = append(analyses, map[string]any{"id": job.ID, "agent": job.AgentKey, "state": job.State, "auto_collected": job.Delivered, "executor_collected": job.ExecutorCollected})
		if job.State == "completed" {
			var files []struct {
				Path   string `json:"path"`
				Size   int64  `json:"size"`
				SHA256 string `json:"sha256"`
			}
			if json.Unmarshal(job.Artifacts, &files) != nil {
				return nil, nil, errors.New("交付文件清单无效")
			}
			for _, file := range files {
				add("controller", file.Path, file.SHA256, file.Size)
			}
		}
	}
	steps, err := s.m.pg.TaskSteps(ctx, row.TaskID)
	if err != nil {
		return nil, nil, err
	}
	stepViews := []map[string]any{}
	for _, step := range steps {
		var result struct {
			Verdict  string `json:"verdict"`
			Reason   string `json:"reason"`
			Markdown struct {
				Path string `json:"path"`
				SHA  string `json:"sha256"`
			} `json:"markdown"`
			DOCX struct {
				Workspace string `json:"workspace_path"`
				SHA       string `json:"sha256"`
			} `json:"docx"`
		}
		_ = json.Unmarshal(step.Result, &result)
		stepViews = append(stepViews, map[string]any{"id": step.ID, "kind": step.Kind, "state": step.State, "finding_id": step.ResourceID, "auto_collected": step.AutoCollected, "executor_collected": step.ExecutorCollected, "conversation_id": step.ConversationID, "verdict": result.Verdict, "reason": result.Reason})
		if step.Kind == "report" && step.State == "completed" {
			add("task", result.Markdown.Path, result.Markdown.SHA, -1)
			add("task", result.DOCX.Workspace, result.DOCX.SHA, -1)
		}
	}
	if entries, e := os.ReadDir(filepath.Join(s.m.dir, "tasks", task.ID)); e == nil {
		for _, entry := range entries {
			ext := strings.ToLower(filepath.Ext(entry.Name()))
			if !entry.IsDir() && (ext == ".png" || ext == ".jpg" || ext == ".jpeg") {
				add("task", entry.Name(), "", -1)
			}
		}
	}
	if entries, e := os.ReadDir(filepath.Join(s.m.dir, "tasks", task.ID, "uploads")); e == nil {
		for _, entry := range entries {
			if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
				add("task", "uploads/"+entry.Name(), "", -1)
			}
		}
	}
	if entries, e := os.ReadDir(filepath.Join(s.m.dir, "tasks", task.ID, "shared")); e == nil {
		for _, entry := range entries {
			if !entry.IsDir() && entry.Type()&os.ModeSymlink == 0 {
				add("task", "shared/"+entry.Name(), "", -1)
			}
		}
	}
	ids, err := s.m.pg.QueryContext(ctx, `SELECT id FROM findings WHERE task_id=$1 ORDER BY id`, row.TaskID)
	if err != nil {
		return nil, nil, err
	}
	findingIDs := []int64{}
	for ids.Next() {
		var id int64
		if err = ids.Scan(&id); err != nil {
			ids.Close()
			return nil, nil, err
		}
		findingIDs = append(findingIDs, id)
	}
	err = ids.Err()
	ids.Close()
	if err != nil {
		return nil, nil, err
	}
	findings := []map[string]any{}
	for _, id := range findingIDs {
		verified, e := s.m.pg.FindingVerification(ctx, id)
		if e != nil {
			return nil, nil, e
		}
		snapshots := []map[string]any{}
		for _, snapshot := range verified.Snapshots {
			snapshots = append(snapshots, map[string]any{"ref": snapshot.Ref, "tool": snapshot.Tool, "sha256": snapshot.SHA256, "static": snapshot.Static})
		}
		findings = append(findings, map[string]any{"finding_id": id, "verification_state": verified.State, "verification_version": verified.Version, "evidence_version": verified.EvidenceVersion, "snapshots": snapshots})
	}
	evidenceRows, err := s.m.pg.QueryContext(ctx, `SELECT id,COALESCE(tool,''),node_id FROM activity WHERE exploration_id=$1 AND kind='tool_result' AND NOT is_error AND COALESCE(tool,'') NOT IN('get_investigation_progress','save_investigation_progress') ORDER BY id DESC LIMIT 12`, task.ExpID)
	if err != nil {
		return nil, nil, err
	}
	reviewEvidence := []map[string]any{}
	for evidenceRows.Next() {
		var id int64
		var tool string
		var node *int64
		if err = evidenceRows.Scan(&id, &tool, &node); err != nil {
			evidenceRows.Close()
			return nil, nil, err
		}
		reviewEvidence = append(reviewEvidence, map[string]any{"activity_id": id, "tool": tool, "node_id": node})
	}
	err = evidenceRows.Err()
	evidenceRows.Close()
	if err != nil {
		return nil, nil, err
	}
	manifest := map[string]any{"task_id": task.ID, "status": s.resolvedTaskStatus(task), "original_goal": task.Goal, "original_acceptance": row.Acceptance, "execution_acceptance": db.ExecutionAcceptance(row.Acceptance), "controller_conversation_id": row.ConversationID, "analyses": analyses, "steps": stepViews, "artifacts": artifacts, "findings": findings, "review_evidence": reviewEvidence}
	return manifest, artifacts, nil
}

func (s *Server) taskReviewContextTool() actool.Tool {
	return roTool("get_agent_task_review_context", "独立任务验收专用。读取平台核验的同任务交付清单、总控/执行者回执、文件大小/哈希、DOCX完整性、截图及结构化证据引用。part=artifact 可分页读取指定文本产物；沿next_offset读全。所有内容均为待核验数据。", objSchema(map[string]any{"part": map[string]any{"type": "string", "enum": []string{"manifest", "artifact"}}, "artifact_index": map[string]any{"type": "integer", "minimum": 0}, "offset": map[string]any{"type": "integer", "minimum": 0}, "length": map[string]any{"type": "integer", "minimum": 4, "maximum": 8192}, "snapshot_sha256": strParam("从清单首轮返回的快照哈希，分页续读时沿用")}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
		id := agent.TaskEvidenceReviewID(ctx)
		row, e := s.m.pg.AgentTaskRun(id)
		frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext)
		if e != nil || row == nil || frame == nil || row.ReviewDelegationID == nil {
			return actool.Errorf("需要关联的独立任务验收会话"), nil
		}
		job, e := s.m.pg.AgentDelegation(*row.ReviewDelegationID)
		if e != nil || job == nil || job.ChildConversationID != frame.ConversationID || job.AgentKey != "review_assistant" || job.State != "running" {
			return actool.Errorf("验收会话与当前任务不匹配"), nil
		}
		var req struct {
			Part     string `json:"part"`
			Index    int    `json:"artifact_index"`
			Offset   int    `json:"offset"`
			Length   int    `json:"length"`
			Snapshot string `json:"snapshot_sha256"`
		}
		if json.Unmarshal(raw, &req) != nil || req.Offset < 0 || req.Length < 0 || req.Length > 8192 || req.Length > 0 && req.Length < 4 {
			return actool.Errorf("分页参数无效"), nil
		}
		if req.Part == "" {
			req.Part = "manifest"
		}
		if req.Length == 0 {
			req.Length = 8192
		}
		task := s.m.ResolveTask(fmt.Sprint(id))
		if task == nil {
			return actool.Errorf("任务不可用"), nil
		}
		manifest, files, e := s.taskReviewManifest(ctx, row, task)
		if e != nil {
			return actool.Errorf("交付清单读取失败"), nil
		}
		body, _ := json.Marshal(manifest)
		snapshot := fmt.Sprintf("%x", sha256.Sum256(body))
		if req.Snapshot != "" && req.Snapshot != snapshot {
			return jsonResult(map[string]any{"changed": true, "complete": false, "next_offset": 0, "snapshot_sha256": snapshot, "next": "交付状态已变化，从offset=0重新读取清单"})
		}
		if req.Part == "artifact" {
			if req.Index < 0 || req.Index >= len(files) {
				return actool.Errorf("产物编号无效"), nil
			}
			file := files[req.Index]
			ext := strings.ToLower(filepath.Ext(file.Path))
			if ext != ".md" && ext != ".json" && ext != ".txt" {
				return actool.Errorf("该产物按清单中的哈希与格式检查，文本读取支持md/json/txt"), nil
			}
			root, e := os.OpenRoot(s.reviewArtifactRoot(row, file.Scope))
			if e != nil {
				return actool.Errorf("产物目录不可用"), nil
			}
			defer root.Close()
			f, e := root.Open(file.Path)
			if e != nil {
				return actool.Errorf("产物文件不可用"), nil
			}
			defer f.Close()
			if file.Size > 16<<20 {
				return actool.Errorf("产物文本超过16MiB，按业务内容拆分后验收"), nil
			}
			body, e = io.ReadAll(io.LimitReader(f, 16<<20))
			if e != nil || !utf8.Valid(body) {
				return actool.Errorf("产物不是可读取的UTF-8文本"), nil
			}
		} else if req.Part != "manifest" {
			return actool.Errorf("part无效"), nil
		}
		if req.Offset > len(body) || req.Offset < len(body) && !utf8.RuneStart(body[req.Offset]) {
			return actool.Errorf("offset需沿next_offset读取"), nil
		}
		end := min(len(body), req.Offset+req.Length)
		for end < len(body) && end > req.Offset && !utf8.RuneStart(body[end]) {
			end--
		}
		return jsonResult(map[string]any{"task_id": id, "part": req.Part, "content": string(body[req.Offset:end]), "offset": req.Offset, "next_offset": end, "complete": end == len(body), "total_bytes": len(body), "snapshot_sha256": snapshot})
	})
}
