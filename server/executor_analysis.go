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
	"time"

	"lansu/agent"
	"lansu/db"
	session "xbai/session"
	actool "xbai/tool"
)

type executorAnalysisOrigin struct {
	IntentID int64
	AgentKey string
}
type executorAnalysisOriginKey struct{}

// Task/intent attribution is supplied by the executing loop, never by model
// arguments. Analysis is a bounded request to two leaf roles, not a grant of
// general delegation or controller lifecycle authority.
func (s *Server) executorAnalysisCaller(ctx context.Context) (*db.AgentTaskRun, *Task, agent.RunInfo, error) {
	info := agent.RunInfoFrom(ctx)
	if ctx.Err() != nil || info.TaskID <= 0 || info.IntentID <= 0 {
		return nil, nil, info, errors.New("需要平台绑定的当前执行意图")
	}
	row, err := s.m.pg.AgentTaskRun(info.TaskID)
	if err != nil || row == nil || !row.ExecutorAnalysisEnabled || (row.ExecutionAgent != "worker" && row.ExecutionAgent != "pentest") {
		return nil, nil, info, errors.New("此任务未启用执行者分析分派；旧任务和单体模式保持原权限")
	}
	task := s.m.ResolveTask(fmt.Sprint(info.TaskID))
	if task == nil {
		return nil, nil, info, errors.New("任务不存在")
	}
	state := task.lifecycleSnapshot()
	if state.Paused || state.Queued || isTerminalStatus(state.Status) || s.engine.IsPaused(task.ID) {
		return nil, nil, info, errors.New("任务已暂停、排队或结束，不发起或恢复分析")
	}
	node, err := task.Store.GetNode(info.IntentID)
	if err != nil || node == nil || node.Kind != db.KindIntent || node.State != "running" {
		return nil, nil, info, errors.New("意图不属于当前任务的运行执行")
	}
	s.engine.workMu.Lock()
	running := s.engine.work[info.IntentID] != nil
	s.engine.workMu.Unlock()
	if !running {
		return nil, nil, info, errors.New("执行上下文已结束")
	}
	return row, task, info, nil
}

func (s *Server) executorAnalysisTools() []actool.Tool {
	return []actool.Tool{
		s.executorDeliveryTool(),
		s.executorAnalysisBatchTool(),
		roTool("list_task_analysis_materials", "执行者读取自己当前任务已保存的分析材料ID和分析请求，支持JS筛选及游标翻页；不发网络请求。任务身份来自平台，不接收其他任务号。", objSchema(map[string]any{"traffic_kind": map[string]any{"type": "string", "enum": []string{"javascript"}}, "traffic_cursor": map[string]any{"type": "integer", "minimum": 0}, "limit": map[string]any{"type": "integer", "minimum": 1, "maximum": 20}}), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Kind   string `json:"traffic_kind"`
				Cursor int64  `json:"traffic_cursor"`
				Limit  int    `json:"limit"`
			}
			if json.Unmarshal(raw, &args) != nil || args.Cursor < 0 || args.Limit < 0 || args.Limit > 20 || (args.Kind != "" && args.Kind != "javascript") {
				return actool.Errorf("材料参数无效"), nil
			}
			row, _, _, err := s.executorAnalysisCaller(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if args.Limit == 0 {
				args.Limit = 8
			}
			index, err := s.controllerTaskMaterials(ctx, row, args.Cursor, args.Limit, args.Kind)
			if err != nil {
				return actool.Errorf("读取当前任务材料失败"), nil
			}
			return jsonResult(index)
		}),
		wrTool("request_task_analysis", "渗透执行者按现场需要请求独立JS或组件助手，只交接本任务保存材料；两项独立分析可同轮提交，随后继续不依赖结果的工作。结果同时返回Auto与当前执行者，不能把请求成功当作完成，不授予子助手继续委派或新目标权限。", objSchema(map[string]any{"agent_key": map[string]any{"type": "string", "enum": []string{"js_analyst", "component_analyst"}}, "instruction": strParam("具体分析缺口、材料范围及所需工作包"), "traffic_ids": map[string]any{"type": "array", "maxItems": 8, "items": map[string]any{"type": "string"}}, "record_ids": map[string]any{"type": "array", "maxItems": 12, "items": map[string]any{"type": "integer", "minimum": 1}}, "new_round": map[string]any{"type": "boolean", "description": "Explicitly request a fresh analysis after checking the previous result; requires a new stable request_key"}, "request_key": strParam("可选稳定重试标识，变更分析要求用新标识")}, "agent_key", "instruction"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			row, task, info, err := s.executorAnalysisCaller(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var args map[string]json.RawMessage
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("分析请求无效"), nil
			}
			if _, present := args["task_id"]; present {
				return actool.Errorf("任务由平台绑定，不接受模型指定 task_id"), nil
			}
			var role, key string
			_ = json.Unmarshal(args["agent_key"], &role)
			_ = json.Unmarshal(args["request_key"], &key)
			if role != "js_analyst" && role != "component_analyst" {
				return actool.Errorf("执行者仅可请求JS与组件分析助手"), nil
			}
			if len(key) > 120 {
				return actool.Errorf("重试标识过长"), nil
			}
			if key != "" {
				key = fmt.Sprintf("executor:%x", sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%s", info.TaskID, info.IntentID, key))))
				args["request_key"], _ = json.Marshal(key)
			}
			owner, err := s.m.pg.GetConversation(row.ConversationID)
			if err != nil || owner == nil {
				return actool.Errorf("任务总控会话不存在"), nil
			}
			s.engine.execMu.Lock()
			taskCtx := s.engine.execCtx[task.ID]
			s.engine.execMu.Unlock()
			if taskCtx == nil || taskCtx.Err() != nil {
				return actool.Errorf("任务执行已停止，不创建后台分析"), nil
			}
			taskCtx = session.WithRuntimeResolver(taskCtx, s.resolveAgentRuntime)
			frame := &delegationContext{ConversationID: owner.ID, RootID: owner.ID, RunID: row.RootRunID, RunContext: taskCtx, Ancestors: []string{owner.AgentKey, row.ExecutionAgent}}
			forward := context.WithValue(ctx, delegationContextKey{}, frame)
			forward = context.WithValue(forward, executorAnalysisOriginKey{}, executorAnalysisOrigin{IntentID: info.IntentID, AgentKey: row.ExecutionAgent})
			args["task_id"], _ = json.Marshal(task.ID)
			body, _ := json.Marshal(args)
			return actool.CallResult(forward, s.delegateTaskAnalysisTool(), body, nil)
		}),
		roTool("get_task_analysis_result", "执行者读取自己当前意图请求的分析结果和交付文件，最多等待120秒（完成即提前返回）；结果仍由Auto独立收取和统筹。完成后复制真实文件到本意图analysis-results目录。不恢复任务、不把失败当成功。", objSchema(map[string]any{"delegation_id": map[string]any{"type": "integer", "minimum": 1}, "wait_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": maxControllerWaitSeconds}}, "delegation_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ID   int64 `json:"delegation_id"`
				Wait int   `json:"wait_seconds"`
			}
			if json.Unmarshal(raw, &args) != nil || args.ID <= 0 || args.Wait < 0 || args.Wait > maxControllerWaitSeconds {
				return actool.Errorf("结果读取参数无效"), nil
			}
			row, _, info, err := s.executorAnalysisCaller(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			started := time.Now()
			until := started.Add(time.Duration(args.Wait) * time.Second)
			for {
				s.reconcilePendingDelegationFinishes(ctx)
				job, err := s.m.pg.AgentDelegation(args.ID)
				if err != nil || job == nil || job.ParentConversationID != row.ConversationID || job.AnalysisTaskID == nil || *job.AnalysisTaskID != info.TaskID {
					return actool.Errorf("分析不属于当前执行意图"), nil
				}
				allowed, e := s.m.pg.AnalysisRecipient(ctx, job.ID, info.IntentID)
				if e != nil || !allowed {
					return actool.Errorf("分析不属于当前执行意图"), nil
				}
				if job.State != "queued" && job.State != "running" {
					files := []map[string]any{}
					if job.State == "completed" {
						var e error
						recipientJob := *job
						recipientJob.RequestedByIntentID = &info.IntentID
						files, e = s.copyExecutorAnalysisFiles(&recipientJob)
						if e != nil {
							return actool.Errorf("分析完成，但文件同步失败，可重试当前读取"), nil
						}
					}
					if err = s.m.pg.CollectAnalysisRecipient(ctx, job.ID, info.IntentID); err != nil {
						return actool.Errorf("分析已读取，但执行者回执保存失败，请重试"), nil
					}
					s.engine.clearAnalysisNotice(info.IntentID, job.ID)
					summary := []rune(job.Result)
					return jsonResult(map[string]any{"delegation_id": job.ID, "state": job.State, "result": string(summary[:min(len(summary), 2000)]), "result_preview_truncated": len(summary) > 2000, "error": job.Error, "artifacts": files, "files_synchronized": job.State == "completed", "executor_collected": true, "auto_collected": job.Delivered, "next": "files_synchronized=true时平台已实际复制并核对文件，回执给出路径/大小/哈希，无需再LS或Shell核对目录。artifacts[].content_complete=true表示已返回完整JSON，无需再次Read同一正文；路径相对当前意图工作目录，Read原样使用path，不再拼tasks/或i编号。其他文件按实际需要读取。按原授权范围使用分析事实，条件性推断仍需验证；Auto负责改变优先级和最终验收。"})
				}
				if !time.Now().Before(until) {
					return jsonResult(map[string]any{"delegation_id": job.ID, "state": job.State, "next": "继续独立工作或等待结果；完成通知会回到当前意图与Auto。"})
				}
				pollStep := 250 * time.Millisecond
				if time.Since(started) >= 5*time.Second {
					pollStep = 1000 * time.Millisecond
				}
				timer := time.NewTimer(pollStep)
				select {
				case <-ctx.Done():
					timer.Stop()
					return actool.Errorf("等待已取消"), nil
				case <-timer.C:
				}
			}
		}),
	}
}

func (s *Server) copyExecutorAnalysisFiles(job *db.AgentDelegation) ([]map[string]any, error) {
	files := []map[string]any{}
	inlineRemaining := 16384
	if job.AnalysisTaskID == nil || job.RequestedByIntentID == nil {
		return files, errors.New("缺少请求归属")
	}
	parent := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ParentConversationID))
	destination := filepath.Join(s.m.dir, "tasks", fmt.Sprint(*job.AnalysisTaskID), fmt.Sprintf("i%d", *job.RequestedByIntentID))
	if err := os.MkdirAll(destination, 0700); err != nil {
		return nil, err
	}
	var receipts []struct {
		Path   string `json:"path"`
		SHA256 string `json:"sha256"`
	}
	if len(job.Artifacts) > 0 && json.Unmarshal(job.Artifacts, &receipts) != nil {
		return nil, errors.New("交付文件清单无效")
	}
	expected := map[string]string{}
	for _, receipt := range receipts {
		expected[receipt.Path] = receipt.SHA256
	}
	for _, name := range job.OutputFiles {
		local, err := delegationLocalPath(parent, name)
		if err != nil {
			return nil, err
		}
		target := filepath.Join("analysis-results", fmt.Sprint(job.ID), local)
		source := filepath.Join("delegations", fmt.Sprint(job.ID), local)
		recordedSHA := expected[filepath.ToSlash(source)]
		size, digest, err := copyDelegationArtifact(parent, source, destination, target, recordedSHA)
		if err != nil {
			return nil, err
		}
		file := map[string]any{"path": filepath.ToSlash(target), "size": size, "sha256": digest, "integrity_verified": recordedSHA != "", "path_base": "current_intent_working_directory"}
		// Small complete JSON work packages travel with their verified receipt.
		// Larger deliveries remain on disk with their exact relative Read path.
		if strings.HasSuffix(name, ".json") && size <= int64(inlineRemaining) {
			root, e := os.OpenRoot(destination)
			if e != nil {
				return nil, e
			}
			body, e := root.ReadFile(target)
			root.Close()
			if e != nil || jsHash(body) != digest {
				return nil, errors.New("复制后交付哈希不一致")
			}
			if json.Valid(body) {
				file["content"] = json.RawMessage(body)
				file["content_complete"] = true
				inlineRemaining -= len(body)
			}
		}
		files = append(files, file)
	}
	return files, nil
}

func (s *Server) notifyExecutorAnalysis(job *db.AgentDelegation, state string) {
	if job.AnalysisTaskID == nil {
		return
	}
	if task := s.m.ResolveTask(fmt.Sprint(*job.AnalysisTaskID)); task != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		intents, err := s.m.pg.PendingAnalysisRecipients(ctx, job.ID)
		if err != nil {
			return
		}
		for _, intent := range intents {
			message := fmt.Sprintf("请求的 %s 分析 #%d 已结束，状态 %s；用 get_task_analysis_result 读取真实结果。Auto也已收到通知；不得将推断视为验证完成。", job.AgentKey, job.ID, state)
			s.engine.emitActivity(task, db.Activity{NodeID: &intent, Worker: job.RequestedByAgent, Kind: "progress", Summary: message})
			_ = s.engine.queueAnalysisNotice(intent, job.ID, message)
		}
	}
}

func (e *Engine) pendingExecutorAnalysis(taskID, intentID int64) (string, error) {
	if e.m == nil || e.m.pg == nil {
		return "", nil
	}
	rows, err := e.m.pg.Query(`SELECT d.id,d.state FROM agent_delegations d JOIN agent_task_runs r ON r.task_id=d.analysis_task_id WHERE r.task_id=$1 AND r.executor_analysis_enabled AND ((d.requested_by_intent_id=$2 AND NOT d.executor_collected) OR EXISTS(SELECT 1 FROM analysis_recipients a WHERE a.delegation_id=d.id AND a.intent_id=$2 AND NOT a.collected)) ORDER BY d.id LIMIT 16`, taskID, intentID)
	if err != nil {
		return "", err
	}
	defer rows.Close()
	pending := []string{}
	for rows.Next() {
		var id int64
		var state string
		if err = rows.Scan(&id, &state); err != nil {
			return "", err
		}
		pending = append(pending, fmt.Sprintf("#%d(%s)", id, state))
	}
	if err = rows.Err(); err != nil {
		return "", err
	}
	rows.Close()
	steps, err := e.m.pg.Query(`SELECT id,state FROM agent_task_steps WHERE task_id=$1 AND requested_by_intent_id=$2 AND NOT executor_collected ORDER BY id LIMIT 16`, taskID, intentID)
	if err != nil {
		return "", err
	}
	for steps.Next() {
		var id int64
		var state string
		if err = steps.Scan(&id, &state); err != nil {
			steps.Close()
			return "", err
		}
		pending = append(pending, fmt.Sprintf("流程#%d(%s)：get_requested_task_step", id, state))
	}
	if err = steps.Err(); err != nil {
		steps.Close()
		return "", err
	}
	steps.Close()
	if len(pending) == 0 {
		return "", nil
	}
	return "本意图请求的结果尚未收取：" + strings.Join(pending, ", ") + "。分析用 get_task_analysis_result，流程用 get_requested_task_step，读全后再结束；失败也需读取并如实说明。可继续不依赖结果的工作，不能自动重派或扩范围。", nil
}
