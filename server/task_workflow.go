package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"lansu/agent"
	"lansu/db"
	"lansu/intercept"
	session "xbai/session"
	actool "xbai/tool"
)

type taskStepArgs struct {
	TaskID     string  `json:"task_id"`
	Kind       string  `json:"kind"`
	FindingID  int64   `json:"finding_id"`
	Notes      string  `json:"notes"`
	RequestKey string  `json:"request_key"`
	DependsOn  []int64 `json:"depends_on"`
	RetryOf    *int64  `json:"-"`
}

func (s *Server) taskWorkflowTools() []actool.Tool {
	params := map[string]any{"task_id": strParam("当前总控拥有的正式任务ID"), "kind": map[string]any{"type": "string", "enum": []string{"assets", "reproduce", "retest", "report"}}, "finding_id": map[string]any{"type": "integer", "minimum": 1, "description": "复现/复测/漏洞报告的真实 finding_id；资产梳理省略"}, "notes": strParam("具体工作、范围、验收与本次补充说明"), "request_key": strParam("稳定重试标识；新一轮复测/重新报告使用新标识"), "depends_on": map[string]any{"type": "array", "maxItems": 8, "items": map[string]any{"type": "integer", "minimum": 1}}}
	return []actool.Tool{
		s.controlTaskStepTool(),
		wrTool("start_agent_task_step", "总控发起同任务资产梳理、候选漏洞主动复现、修复后复测或已确认漏洞报告。使用专用业务记录和受限角色，不通过普通聊天假冒复现。依赖未完成可排队；重试沿用request_key。创建不等于完成，需读取结果；报告仅限已独立确认且有当前证据的漏洞。", objSchema(params, "task_id", "kind", "notes", "request_key"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args taskStepArgs
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("流程参数无效"), nil
			}
			row, task, err := s.ownedAgentTask(ctx, args.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			step, err := s.createTaskStep(ctx, row, task, args, nil)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return s.taskStepResponse(ctx, step, false, false, 0, 8192)
		}),
		wrTool("request_task_step", "正式执行者请求自己任务内的资产梳理或独立漏洞复现；只能引用本任务finding_id，不接受任务号，不授予任意角色分派。结果同时给Auto和原执行者。继续独立工作，结束前收取结果。修复后复测和报告由总控发起。", objSchema(map[string]any{"kind": map[string]any{"type": "string", "enum": []string{"assets", "reproduce"}}, "finding_id": map[string]any{"type": "integer", "minimum": 1}, "notes": strParam("分析/复现目的、范围和本次要求"), "request_key": strParam("稳定重试标识"), "depends_on": params["depends_on"]}, "kind", "notes", "request_key"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var rawFields map[string]json.RawMessage
			if json.Unmarshal(raw, &rawFields) != nil {
				return actool.Errorf("流程参数无效"), nil
			}
			if _, exists := rawFields["task_id"]; exists {
				return actool.Errorf("任务由平台绑定"), nil
			}
			var args taskStepArgs
			_ = json.Unmarshal(raw, &args)
			if args.Kind != "assets" && args.Kind != "reproduce" {
				return actool.Errorf("执行者仅可请求资产梳理或同任务漏洞复现"), nil
			}
			row, task, info, err := s.executorAnalysisCaller(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			step, err := s.createTaskStep(ctx, row, task, args, &info.IntentID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return s.taskStepResponse(ctx, step, false, true, 0, 8192)
		}),
		roTool("get_agent_task_step", "总控读取并收取本任务流程结果；offset/length沿next_offset读到complete=true才标记已收取。只读或等待不改变任务生命周期。", objSchema(map[string]any{"task_id": strParam("当前总控拥有的任务ID"), "step_id": map[string]any{"type": "integer", "minimum": 1}, "offset": map[string]any{"type": "integer", "minimum": 0}, "length": map[string]any{"type": "integer", "minimum": 4, "maximum": 8192}, "wait_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": maxControllerWaitSeconds}}, "task_id", "step_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID         string `json:"task_id"`
				ID             int64  `json:"step_id"`
				Offset, Length int
				Wait           int `json:"wait_seconds"`
			}
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("读取参数无效"), nil
			}
			row, _, err := s.ownedAgentTask(ctx, args.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			step, err := s.awaitTaskStep(ctx, row, args.ID, args.Wait)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return s.taskStepResponse(ctx, step, true, false, args.Offset, args.Length)
		}),
		roTool("get_requested_task_step", "执行者读取自己意图请求的资产/复现结果；读全后记录执行者回执，不代替Auto收取，不自动恢复任务。", objSchema(map[string]any{"step_id": map[string]any{"type": "integer", "minimum": 1}, "offset": map[string]any{"type": "integer", "minimum": 0}, "length": map[string]any{"type": "integer", "minimum": 4, "maximum": 8192}, "wait_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": maxControllerWaitSeconds}}, "step_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				ID             int64 `json:"step_id"`
				Offset, Length int
				Wait           int `json:"wait_seconds"`
			}
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("读取参数无效"), nil
			}
			row, _, info, err := s.executorAnalysisCaller(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			step, err := s.awaitTaskStep(ctx, row, args.ID, args.Wait)
			if err != nil || step == nil || step.TaskID != row.TaskID {
				return actool.Errorf("流程不属于当前执行意图"), nil
			}
			recordReceipt := step.RequestedByIntentID != nil && *step.RequestedByIntentID == info.IntentID
			if !recordReceipt && step.RequestedByIntentID != nil && info.IntentID > 0 {
				var origState string
				if qErr := s.m.pg.QueryRowContext(ctx, `SELECT state FROM exploration_nodes WHERE id=$1 AND kind='intent'`, *step.RequestedByIntentID).Scan(&origState); qErr == nil && origState != "open" && origState != "running" {
					// Original requesting intent has already settled/handed off; allow same-task relay intent to collect receipt.
					recordReceipt = true
				}
			}
			// Never pass executor=false from get_requested_task_step: an executor must
			// never record Auto's receipt (auto_collected/delivered). When recordReceipt
			// is false (step belongs to Auto or a still-active sibling intent), return a
			// read-only view with collect=false.
			return s.taskStepResponseForIntent(ctx, step, recordReceipt, true, info.IntentID, args.Offset, args.Length)
		}),
	}
}

func (s *Server) createTaskStep(ctx context.Context, row *db.AgentTaskRun, task *Task, args taskStepArgs, intent *int64) (*db.TaskStep, error) {
	if !row.WorkflowEnabled {
		return nil, errors.New("完整流程仅对新建协作任务启用；现有任务权限保持不变")
	}
	if strings.TrimSpace(args.Notes) == "" || len(args.Notes) > 12000 || args.RequestKey == "" || len(args.RequestKey) > 120 {
		return nil, errors.New("需要具体说明和稳定request_key")
	}
	_, frame, callerErr := s.delegationCaller(ctx)
	runID := row.RootRunID
	if callerErr == nil {
		runID = frame.RunID
	}
	if intent != nil {
		runID = row.RootRunID
		args.RequestKey = fmt.Sprintf("executor:%x", sha256.Sum256([]byte(fmt.Sprintf("%d:%d:%s", row.TaskID, *intent, args.RequestKey))))
	}
	in := db.TaskStep{TaskID: row.TaskID, ControllerID: row.ConversationID, RootRunID: runID, RequestedByIntentID: intent, Kind: args.Kind, ResourceID: args.FindingID, Notes: args.Notes, DependsOn: args.DependsOn, RequestKey: args.RequestKey, RetryOf: args.RetryOf}
	// A retry reads the original result; it does not authorize new execution.
	// Resolve it before current lifecycle and finding-version checks.
	existing, err := s.m.pg.TaskStepByRequest(ctx, row.TaskID, row.ConversationID, args.RequestKey)
	if err != nil {
		return nil, err
	}
	if existing != nil {
		if !existing.SameRequest(in) {
			return nil, errors.New("request_key 已用于不同工作")
		}
		return existing, nil
	}
	if err := s.captureTaskWritable(row.TaskID); err != nil {
		return nil, err
	}
	var version, verificationVersion int64
	if args.Kind != "assets" {
		f, err := s.m.pg.GetFinding(args.FindingID)
		if err != nil || f == nil || f.TaskID == nil || *f.TaskID != row.TaskID {
			return nil, errors.New("漏洞不属于当前任务")
		}
		version = f.EvidenceVersion
		verificationVersion = f.VerificationVersion
	}
	if args.Kind == "reproduce" {
		state := task.lifecycleSnapshot()
		if state.Paused || state.Queued || isTerminalStatus(state.Status) || !row.CaptureRequired {
			return nil, errors.New("主动复现要求当前已授权并启用采集的运行任务，不恢复暂停任务")
		}
	}
	body, _ := json.Marshal(map[string]any{"task_id": row.TaskID, "kind": args.Kind, "resource": args.FindingID, "notes": args.Notes, "dependencies": args.DependsOn, "intent": intent, "retry_of": args.RetryOf})
	in.Fingerprint = fmt.Sprintf("%x", sha256.Sum256(body))
	in.InputEvidenceVersion, in.InputVerificationVersion = version, verificationVersion
	step, created, err := s.m.pg.CreateTaskStep(ctx, in)
	if err != nil {
		return nil, err
	}
	if created {
		go s.pumpTaskSteps(s.ctx)
	}
	return step, nil
}

func (s *Server) awaitTaskStep(ctx context.Context, row *db.AgentTaskRun, id int64, seconds int) (*db.TaskStep, error) {
	if id <= 0 || seconds < 0 || seconds > maxControllerWaitSeconds {
		return nil, errors.New("流程读取参数无效")
	}
	started := time.Now()
	until := started.Add(time.Duration(seconds) * time.Second)
	for {
		step, err := s.m.pg.TaskStep(ctx, id)
		if err != nil || step == nil || step.TaskID != row.TaskID || step.ControllerID != row.ConversationID {
			return nil, errors.New("流程不属于当前任务")
		}
		if step.State != "queued" && step.State != "running" || !time.Now().Before(until) {
			return step, nil
		}
		pollStep := 250 * time.Millisecond
		if time.Since(started) >= 5*time.Second {
			pollStep = 1000 * time.Millisecond
		}
		timer := time.NewTimer(pollStep)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}

func (s *Server) taskStepResponse(ctx context.Context, step *db.TaskStep, collect, executor bool, offset, length int) (actool.Result, error) {
	return s.taskStepResponseForIntent(ctx, step, collect, executor, 0, offset, length)
}

func (s *Server) taskStepResponseForIntent(ctx context.Context, step *db.TaskStep, collect, executor bool, callerIntentID int64, offset, length int) (actool.Result, error) {
	if offset < 0 || length < 0 || length > 8192 || length > 0 && length < 4 {
		return actool.Errorf("结果分页参数无效"), nil
	}
	if length == 0 {
		length = 4096
	}
	meta := *step
	meta.Result = nil
	executorFiles := []map[string]any{}
	terminal := step.State != "queued" && step.State != "running"
	if !terminal {
		return jsonResult(map[string]any{"step": meta, "complete": false, "next": "流程尚未结束；wait_agent_updates 等变化，执行者可继续独立工作。"})
	}
	body := step.Result
	if len(body) == 0 {
		body = []byte(`{}`)
	}
	if offset > len(body) || offset < len(body) && !utf8.RuneStart(body[offset]) {
		return actool.Errorf("offset无效，请沿next_offset读取"), nil
	}
	end := min(len(body), offset+length)
	for end < len(body) && end > offset && !utf8.RuneStart(body[end]) {
		end--
	}
	complete, next := offset == 0 && end == len(body), end
	if collect {
		var err error
		complete, next, err = s.m.pg.RecordTaskStepRead(ctx, step.ID, executor, offset, end, len(body))
		if err != nil {
			return actool.Errorf("保存读取进度失败，请重试"), nil
		}
	}
	if collect && complete {
		if step.DelegationID != nil {
			job, e := s.m.pg.AgentDelegation(*step.DelegationID)
			if e != nil || job == nil {
				return actool.Errorf("关联交付不可用"), nil
			}
			if executor {
				if job.State == "completed" {
					recipientJob := *job
					if callerIntentID > 0 {
						recipientJob.RequestedByIntentID = &callerIntentID
					}
					executorFiles, e = s.copyExecutorAnalysisFiles(&recipientJob)
					if e != nil {
						return actool.Errorf("交付文件同步失败，可重试读取"), nil
					}
				}
				// Mark executor_collected for every terminal delegation state (including
				// failed/cancelled) so steerHooks.Stop does not trap the worker waiting
				// for an already-read failed asset step.
				_, e = s.m.pg.ExecContext(ctx, `UPDATE agent_delegations SET executor_collected=true WHERE id=$1`, job.ID)
				if e != nil {
					return actool.Errorf("保存执行者回执失败"), nil
				}
			} else {
				if e = s.m.pg.DeliverAgentDelegation(job.ID); e != nil {
					return actool.Errorf("保存总控交付回执失败"), nil
				}
			}
		}
		column := "auto_collected"
		if executor {
			column = "executor_collected"
		}
		if _, err := s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET `+column+`=true,updated_at=CASE WHEN `+column+` THEN updated_at ELSE now() END WHERE id=$1`, step.ID); err != nil {
			return actool.Errorf("结果已读，但回执保存失败，请重试"), nil
		}
		if executor {
			meta.ExecutorCollected = true
		} else {
			meta.AutoCollected = true
		}
	}
	return jsonResult(map[string]any{"step": meta, "content": string(body[offset:end]), "executor_artifacts": executorFiles, "offset": offset, "page_end": end, "next_offset": next, "complete": complete, "total_bytes": len(body), "next": "沿next_offset补齐未读区间，complete=true后才算收取。原执行者文件以executor_artifacts为准。复现观察还需独立证据复核，失败/受阻不当作已完成目标。"})
}

type workflowStepRun struct {
	cancel    context.CancelCauseFunc
	step      db.TaskStep
	stopping  bool
	finishing bool
}

type workflowQueueFault struct {
	Reason       string    `json:"reason"`
	TaskID       int64     `json:"task_id,omitempty"`
	StepID       int64     `json:"step_id,omitempty"`
	ControllerID int64     `json:"controller_id,omitempty"`
	RootRunID    string    `json:"root_run_id,omitempty"`
	At           time.Time `json:"at"`
}

func (s *Server) blockWorkflowQueue(reason string, taskID, stepID int64) {
	s.workflowBlocked.CompareAndSwap(nil, &workflowQueueFault{Reason: reason, TaskID: taskID, StepID: stepID, At: time.Now().UTC()})
}

func (s *Server) blockWorkflowQueueForCancel(reason string, controllerID int64, rootRunID string) {
	s.workflowBlocked.CompareAndSwap(nil, &workflowQueueFault{Reason: reason, ControllerID: controllerID, RootRunID: strings.TrimSpace(rootRunID), At: time.Now().UTC()})
}

func (s *Server) workflowBlockedReason() string {
	if fault := s.workflowBlocked.Load(); fault != nil {
		return fault.Reason
	}
	return ""
}

func (s *Server) tryRecoverWorkflowQueue(ctx context.Context) bool {
	fault := s.workflowBlocked.Load()
	if fault == nil {
		return true
	}
	if ctx.Err() != nil {
		return false
	}
	if fault.ControllerID > 0 {
		var err error
		if fault.RootRunID == "" {
			_, err = s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET state='cancelled',
				result='{"reason":"总控已停止，排队中的步骤已取消"}',finished_at=now(),updated_at=now()
				WHERE controller_conversation_id=$1 AND state='queued'`, fault.ControllerID)
		} else {
			_, err = s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET state='cancelled',
				result='{"reason":"总控已停止，排队中的步骤已取消"}',finished_at=now(),updated_at=now()
				WHERE controller_conversation_id=$1 AND root_run_id=$2 AND state='queued'`, fault.ControllerID, fault.RootRunID)
		}
		if err != nil {
			return false
		}
		s.workflowBlocked.CompareAndSwap(fault, nil)
		return s.workflowBlocked.Load() == nil
	}
	if fault.TaskID == 0 || fault.StepID == 0 {
		s.workflowRunsMu.Lock()
		activeRuns := len(s.workflowRuns)
		s.workflowRunsMu.Unlock()
		if activeRuns > 0 {
			return false
		}
		if err := errors.Join(s.m.pg.RecoverAgentDelegations(), s.m.pg.RecoverTaskSteps()); err != nil {
			return false
		}
		s.workflowBlocked.CompareAndSwap(fault, nil)
		return s.workflowBlocked.Load() == nil
	}
	step, err := s.m.pg.TaskStep(ctx, fault.StepID)
	if err != nil {
		return false
	}
	if step == nil || step.TaskID != fault.TaskID {
		s.workflowBlocked.CompareAndSwap(fault, nil)
		return s.workflowBlocked.Load() == nil
	}
	s.workflowRunsMu.Lock()
	active := s.workflowRuns[fault.StepID] != nil
	s.workflowRunsMu.Unlock()
	if active {
		return false
	}
	if step.State == "queued" || step.State == "running" {
		if err := s.m.pg.FinishTaskStep(ctx, step.ID, "interrupted", map[string]any{
			"reason": "上一次流程退出时无法保存结束状态，已标记为中断，需要人工检查后重试",
		}); err != nil {
			return false
		}
	}
	s.workflowBlocked.CompareAndSwap(fault, nil)
	return s.workflowBlocked.Load() == nil
}

func (s *Server) runTaskStepQueue(ctx context.Context) {
	ticker := time.NewTicker(750 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.pumpTaskSteps(ctx)
		}
	}
}
func (s *Server) pumpTaskSteps(ctx context.Context) {
	if s.m == nil || s.m.pg == nil || ctx.Err() != nil {
		return
	}
	s.reconcilePendingDelegationFinishes(ctx)
	if !s.tryRecoverWorkflowQueue(ctx) {
		return
	}
	s.workflowMu.Lock()
	defer s.workflowMu.Unlock()
	if s.workflowBlockedReason() != "" {
		return
	}
	// Filter dependency waiters before limiting the batch; otherwise the oldest
	// 32 waiters can indefinitely hide runnable work in other tasks. Interleave
	// owners so a large controller cannot occupy the whole dispatch batch.
	rows, err := s.m.pg.QueryContext(ctx, `WITH eligible AS (
	 SELECT s.id,s.controller_conversation_id FROM agent_task_steps s WHERE s.state='queued' AND (
	 NOT EXISTS(SELECT 1 FROM jsonb_array_elements_text(s.depends_on) x(id) JOIN agent_task_steps d ON d.id=x.id::bigint AND d.task_id=s.task_id WHERE d.state IN('queued','running'))
	 OR EXISTS(SELECT 1 FROM jsonb_array_elements_text(s.depends_on) x(id) LEFT JOIN agent_task_steps d ON d.id=x.id::bigint AND d.task_id=s.task_id WHERE d.id IS NULL OR d.state NOT IN('queued','running','completed')))
	), ranked AS (SELECT id,row_number() OVER(PARTITION BY controller_conversation_id ORDER BY id) lane FROM eligible)
	 SELECT id FROM ranked ORDER BY lane,id LIMIT 32`)
	if err != nil {
		return
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if rows.Scan(&id) == nil {
			ids = append(ids, id)
		}
	}
	rows.Close()
	for _, id := range ids {
		if s.workflowBlocked.Load() != nil {
			return
		}
		step, err := s.m.pg.TaskStep(ctx, id)
		if err != nil || step == nil {
			continue
		}
		ready := true
		failed := false
		for _, depID := range step.DependsOn {
			dep, e := s.m.pg.TaskStep(ctx, depID)
			if e != nil || dep == nil || dep.TaskID != step.TaskID {
				failed = true
				break
			}
			if dep.State != "completed" {
				ready = false
				if dep.State != "queued" && dep.State != "running" {
					failed = true
				}
			}
		}
		if failed {
			_ = s.m.pg.FinishTaskStep(ctx, id, "blocked", map[string]any{"reason": "前置步骤失败或不可用，未启动后续工作"})
			continue
		}
		if !ready {
			continue
		}
		res, err := s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET state='running',updated_at=now() WHERE id=$1 AND state='queued'`, id)
		if err != nil {
			continue
		}
		n, _ := res.RowsAffected()
		if n != 1 {
			continue
		}
		runCtx, cancel := context.WithCancelCause(session.WithRuntimeResolver(s.ctx, s.resolveAgentRuntime))
		step.State = "running"
		s.workflowRunsMu.Lock()
		if s.workflowRuns == nil {
			s.workflowRuns = make(map[int64]*workflowStepRun)
		}
		s.workflowRuns[id] = &workflowStepRun{cancel: cancel, step: *step}
		s.workflowRunsMu.Unlock()
		if s.workflowBlocked.Load() != nil {
			cancel(agent.AbortChatStoppedByUser)
			s.finishWorkflowRun(runCtx, step, "cancelled", nil)
			return
		}
		go s.executeTaskStep(runCtx, cancel, step)
	}
}

func (s *Server) executeTaskStep(ctx context.Context, cancel context.CancelCauseFunc, step *db.TaskStep) {
	state := "failed"
	var result any = map[string]any{"reason": "流程退出前未产生结果"}
	defer func() {
		if rec := recover(); rec != nil {
			state = "failed"
			result = map[string]any{"reason": "后台流程执行发生内部异常，已安全中止"}
			log.Printf("[workflow] step %d panic recovered: %v", step.ID, rec)
		}
		s.finishWorkflowRun(ctx, step, state, result)
		cancel(agent.AbortChatTurnFinished)
		go s.pumpTaskSteps(s.ctx)
	}()
	finish := func(nextState string, nextResult any) {
		state, result = nextState, nextResult
	}
	row, err := s.m.pg.AgentTaskRun(step.TaskID)
	task := s.m.ResolveTask(fmt.Sprint(step.TaskID))
	if err != nil || row == nil || task == nil || !row.WorkflowEnabled {
		finish("blocked", map[string]any{"reason": "任务或流程权限不可用"})
		return
	}
	if err = s.captureTaskWritable(step.TaskID); err != nil {
		finish("blocked", map[string]any{"reason": err.Error()})
		return
	}
	if step.Kind == "assets" {
		result, e := s.runAssetTaskStep(ctx, step, row, task)
		if e != nil {
			finish("blocked", map[string]any{"reason": e.Error()})
		} else {
			finish("completed", result)
		}
		return
	}
	if step.Kind == "reproduce" {
		state := task.lifecycleSnapshot()
		if state.Paused || state.Queued || isTerminalStatus(state.Status) || !row.CaptureRequired {
			finish("blocked", map[string]any{"reason": "原任务已暂停或结束，未发起目标交互"})
			return
		}
		s.engine.execMu.Lock()
		taskCtx := s.engine.execCtx[task.ID]
		s.engine.execMu.Unlock()
		if taskCtx == nil || taskCtx.Err() != nil {
			finish("blocked", map[string]any{"reason": "原执行上下文已结束"})
			return
		}
		stop := context.AfterFunc(taskCtx, func() { cancel(agent.AbortPausedByOrchestrator) })
		defer stop()
	}
	release, e := s.acquireDelegationSlot(ctx, step.ControllerID)
	if e != nil {
		finish("cancelled", map[string]any{"reason": "等待执行名额时停止"})
		return
	}
	defer release()
	_, _ = s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET started_at=COALESCE(started_at,now()) WHERE id=$1 AND state='running'`, step.ID)
	if step.Kind == "report" {
		result, e := s.runReportTaskStep(ctx, step, row, task)
		if e != nil {
			finish("blocked", map[string]any{"reason": e.Error()})
		} else {
			finish("completed", result)
		}
		return
	}
	f, e := s.m.pg.GetFinding(step.ResourceID)
	if e != nil || f == nil || f.TaskID == nil || *f.TaskID != step.TaskID {
		finish("blocked", map[string]any{"reason": "漏洞不属于本任务"})
		return
	}
	actor, e := s.m.pg.GetAgentByKey("retester")
	if e != nil || actor == nil || !actor.Enabled || s.resolveChatAgent(&db.Conversation{AgentKey: "retester"}) == nil {
		finish("blocked", map[string]any{"reason": "复现/复测Agent或模型未就绪"})
		return
	}
	r, conv, created, e := s.m.pg.CreateFindingRetest(ctx, f.ID, step.Notes, db.FindingRetestOptions{Purpose: step.Kind, TaskStepID: &step.ID})
	if e != nil || !created || conv == nil {
		reason := "已有复现/复测正在执行，未重复创建"
		if e != nil {
			reason = e.Error()
		}
		finish("blocked", map[string]any{"reason": reason})
		return
	}
	_, _ = s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET conversation_id=$2,retest_id=$3,updated_at=now() WHERE id=$1`, step.ID, conv.ID, r.ID)
	busy := s.convBusyKey(conv.ID)
	s.chatMu.Lock()
	s.chatBusy[busy] = true
	s.chatMu.Unlock()
	if _, e = s.runScopedBusinessConversation(ctx, conv, r.InitialMessage(), task); e != nil {
		finish("failed", map[string]any{"reason": "复现执行失败，查看关联会话", "conversation_id": conv.ID, "retest_id": r.ID})
		return
	}
	r, e = s.m.pg.FindingRetestForConversation(ctx, conv.ID)
	if e != nil || r == nil || r.Status != "completed" || r.Verdict == "" {
		finish("failed", map[string]any{"reason": "未保存有效复现/复测结果", "conversation_id": conv.ID})
		return
	}
	state = "completed"
	if r.Verdict == "inconclusive" {
		state = "blocked"
	}
	finish(state, map[string]any{"kind": step.Kind, "retest_id": r.ID, "finding_id": r.FindingID, "conversation_id": conv.ID, "verdict": r.Verdict, "summary": r.Summary, "evidence": r.Evidence, "independent_confirmation_required": step.Kind == "reproduce"})
}

func (s *Server) finishWorkflowRun(ctx context.Context, step *db.TaskStep, state string, result any) {
	s.workflowRunsMu.Lock()
	run := s.workflowRuns[step.ID]
	if ctx.Err() != nil || (run != nil && run.stopping) {
		state = "cancelled"
		result = map[string]any{"reason": "后台流程已停止"}
	}
	if run != nil {
		run.finishing = true
	}
	s.workflowRunsMu.Unlock()
	saveCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	err := s.m.pg.FinishTaskStep(saveCtx, step.ID, state, result)
	cancel()
	if err != nil {
		s.blockWorkflowQueue("有流程步骤的结束状态未能写入数据库，流程队列已暂停", step.TaskID, step.ID)
	}
	s.workflowRunsMu.Lock()
	delete(s.workflowRuns, step.ID)
	s.workflowRunsMu.Unlock()
	if err != nil {
		log.Printf("[workflow] step %d completion persistence failed: %v", step.ID, err)
		return
	}
	s.notifyTaskStep(step, state)
}

func (s *Server) runScopedBusinessConversation(ctx context.Context, c *db.Conversation, prompt string, task *Task) (string, error) {
	ctx = intercept.WithConvID(ctx, c.ID)
	ctx = agent.WithRunInfo(ctx, agent.RunInfo{TaskID: func() int64 { id, _ := strconv.ParseInt(task.ID, 10, 64); return id }(), ExplorationID: task.ExpID})
	ctx, cancel := context.WithCancelCause(ctx)
	busy := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	s.chatBusy[busy] = true
	s.chatCancel[busy] = cancel
	s.chatMu.Unlock()
	if c.AgentKey == "reporter" {
		metadata := agent.BusinessRunFrom(ctx)
		metadata.Mode = "report"
		metadata.TaskID = agent.RunInfoFrom(ctx).TaskID
		ctx = agent.WithBusinessRun(ctx, metadata)
	}
	err := s.runConversationTurn(ctx, cancel, c, prompt, busy)
	var text string
	_ = s.m.pg.QueryRow(`SELECT detail FROM conversation_activities WHERE conversation_id=$1 AND kind='result' ORDER BY id DESC LIMIT 1`, c.ID).Scan(&text)
	return text, err
}

func (s *Server) notifyTaskStep(step *db.TaskStep, state string) {
	message := fmt.Sprintf("任务 #%d 的流程 #%d · %s 已结束：%s。读取实际结果后继续计划。", step.TaskID, step.ID, step.Kind, state)
	_, _ = s.m.pg.AppendConvActivity(step.ControllerID, db.Activity{Kind: "progress", Worker: "auto", Summary: message})
	if task := s.m.ResolveTask(fmt.Sprint(step.TaskID)); task != nil {
		s.engine.emitActivity(task, db.Activity{NodeID: step.RequestedByIntentID, Kind: "progress", Worker: step.Kind, Summary: message})
		if step.RequestedByIntentID != nil {
			_ = s.engine.SteerWork(*step.RequestedByIntentID, fmt.Sprintf("流程 #%d(%s)已结束，用 get_requested_task_step 读取结果；Auto也会收取。", step.ID, state))
		}
	}
}

func (s *Server) runAssetTaskStep(ctx context.Context, step *db.TaskStep, row *db.AgentTaskRun, task *Task) (any, error) {
	graph, err := s.m.Assets().BuildCoverageGraph(step.TaskID, task.ExpID)
	if err != nil {
		return nil, err
	}
	if len(graph.Nodes) == 0 {
		return nil, errors.New("没有当前任务资产，先由执行者采集，未空派资产助手")
	}
	body, err := json.Marshal(graph)
	if err != nil || len(body) > 8<<20 {
		return nil, errors.New("资产快照过大，请按任务范围分批梳理")
	}
	parent := filepath.Join(s.m.dir, "sessions", s.convBusyKey(step.ControllerID))
	relative := filepath.Join("workflow-inputs", fmt.Sprint(step.ID), "assets.json")
	if err = os.MkdirAll(filepath.Join(parent, filepath.Dir(relative)), 0700); err != nil {
		return nil, err
	}
	if err = os.WriteFile(filepath.Join(parent, relative), body, 0600); err != nil {
		return nil, err
	}
	owner, err := s.m.pg.GetConversation(step.ControllerID)
	if err != nil || owner == nil {
		return nil, errors.New("总控会话不可用")
	}
	forward := context.WithValue(ctx, delegationContextKey{}, &delegationContext{ConversationID: owner.ID, RootID: owner.ID, RunID: step.RootRunID, RunContext: ctx, Ancestors: []string{owner.AgentKey}})
	forward, _ = withDelegationRequest(forward, "step:"+fmt.Sprint(step.ID), map[string]any{"step": step.ID, "graph_sha256": fmt.Sprintf("%x", sha256.Sum256(body))})
	request := forward.Value(delegationRequestKey{}).(db.DelegationRequest)
	request.AnalysisTaskID = &step.TaskID
	request.RequestedByIntentID = step.RequestedByIntentID
	if step.RequestedByIntentID != nil {
		request.RequestedByAgent = row.ExecutionAgent
	}
	forward = context.WithValue(forward, delegationRequestKey{}, request)
	job, err := s.startAgentDelegation(forward, "asset_mapper", "agent", "只分析交接资产快照，保留真实zone/zone_reason及未知；不探测、不改资产库。输出资产关系和网络拓扑，保存 asset-analysis.json 与 asset-analysis.md。\n"+step.Notes, []string{filepath.ToSlash(relative)}, []string{"asset-analysis.json", "asset-analysis.md"})
	if err != nil {
		return nil, err
	}
	_, _ = s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET delegation_id=$2,conversation_id=$3,updated_at=now() WHERE id=$1`, step.ID, job.ID, job.ChildConversationID)
	started := false
	for {
		stored, e := s.m.pg.AgentDelegation(job.ID)
		if e != nil {
			return nil, e
		}
		if stored == nil {
			return nil, errors.New("资产分析关联会话已被删除")
		}
		if !started && stored.State != "queued" {
			_, _ = s.m.pg.ExecContext(ctx, `UPDATE agent_task_steps SET started_at=COALESCE(started_at,now()) WHERE id=$1 AND state='running'`, step.ID)
			started = true
		}
		if stored.State != "queued" && stored.State != "running" {
			if stored.State != "completed" {
				return nil, errors.New("资产分析未成功交付，查看关联会话")
			}
			return map[string]any{"delegation_id": job.ID, "conversation_id": job.ChildConversationID, "summary": stored.Result, "artifacts": json.RawMessage(stored.Artifacts)}, nil
		}
		timer := time.NewTimer(300 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return nil, ctx.Err()
		case <-timer.C:
		}
	}
}
