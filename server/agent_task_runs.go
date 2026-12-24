package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/traffic"
	session "xbai/session"
	actool "xbai/tool"
)

type startAgentTaskArgs struct {
	RequestKey     string   `json:"request_key"`
	Description    string   `json:"description"`
	Goal           string   `json:"goal"`
	Scope          string   `json:"scope"`
	EngagementMode string   `json:"engagement_mode"`
	ScopeMode      string   `json:"scope_mode"`
	ExecutionAgent string   `json:"execution_agent"`
	Acceptance     []string `json:"acceptance"`
	RecordTraffic  *bool    `json:"record_traffic"`
	TimeoutSeconds int      `json:"timeout_seconds"`
	WorkerCount    *int     `json:"worker_count"`
}

func (s *Server) managedTaskTools() []actool.Tool {
	return []actool.Tool{
		s.taskReviewContextTool(),
		s.acknowledgeTaskFeedbackTool(),
		s.waitAgentUpdatesTool(),
		s.agentTaskMaterialsTool(),
		s.steerAgentTaskTool(),
		s.delegateTaskAnalysisTool(),
		s.agentTaskAnalysisTool(),
		wrTool("start_agent_task", "创建真实评测任务并闭环跟踪。用户指定“打穿/进内网”时传 engagement_mode=\"breach\"；指定“挖洞/SRC”时传 engagement_mode=\"src\"。执行角色可选 worker、pentest、js_analyst、component_analyst，或三个攻击专职角色 auth_logic_tester（认证/越权矩阵/业务状态机/竞态）、injection_tester（SQLi/SSRF/XXE/SSTI/上传/RCE 及 OOB 盲打）、client_xss_tester（DOM/Stored XSS/CORS/PostMessage 及浏览器真执行取证）；按场景选最贴合的专职角色，跨域综合或拿不准时用 pentest/worker。均受任务引擎与独立验收监督。提供范围和可核验验收条件，默认准备专属采集通道；同一 request_key 重试不重复创建。之后 get_agent_task 等待、request_agent_task_review 独立验收、再 get_agent_task 收取。软件文件维护继续使用普通委派。TSecBench 题目需通过受管评测调度器取得题目绑定，不能用普通任务代替答案提交。",
			objSchema(map[string]any{"request_key": strParam("本会话稳定的工作标识，重试沿用原值"), "description": strParam("任务标题"), "goal": strParam("用户要求达成的具体目标"), "scope": strParam("任务目标、范围和约束"), "engagement_mode": map[string]any{"type": "string", "enum": []string{"breach", "src"}, "description": "作战模式（可选）：breach=打穿直入内网（外网突破后凭据收割、内网探测与横向纵深，不套用SRC点到为止限制）；src=SRC挖洞（严格走绑定的SRC红线Skill，最小无害PoC即停，禁止横向进内网）"}, "scope_mode": map[string]any{"type": "string", "enum": []string{"autonomous", "explicit"}, "description": "资产范围模式（可选）：autonomous=宽泛企业/SRC目标，未限定具体域名/URL/IP，需由任务引擎先自主收集官方在范围全部可收资产再挖洞；explicit=用户已明确给定具体域名/子域/URL/IP/产品范围，严格在给定范围内执行不越界"}, "execution_agent": map[string]any{"type": "string", "enum": []string{"worker", "pentest", "js_analyst", "component_analyst", "auth_logic_tester", "injection_tester", "client_xss_tester"}, "default": "worker"}, "acceptance": map[string]any{"type": "array", "minItems": 1, "maxItems": 12, "items": strParam("可用事实、执行记录或平台返回核验的完成条件")}, "record_traffic": map[string]any{"type": "boolean", "description": "worker/pentest 默认开启新采集；JS/组件材料分析默认关闭新采集，仍可读取既有流量，需要新请求时显式开启"}, "timeout_seconds": map[string]any{"type": "integer", "minimum": 0}, "worker_count": map[string]any{"type": "integer", "minimum": 1, "maximum": 50, "description": "New task execution slots; use distinct planned intents, never duplicate the same work."}}, "request_key", "description", "goal", "scope", "acceptance"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
				var args startAgentTaskArgs
				if json.Unmarshal(raw, &args) != nil {
					return actool.Errorf("任务参数无效"), nil
				}
				row, err := s.startAgentTask(ctx, args)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return s.agentTaskResult(row, false)
			}),
		roTool("get_agent_task", "读取本总控创建的真实任务、保存材料和独立验收状态。wait_seconds 最多120秒，进度或助手状态变化即提前返回；多任务/助手并行监督优先 wait_agent_updates，详情读取用 wait_seconds=0。只有独立验收结束且结果已收取才报告 accepted；done 仅表示执行引擎停止。", objSchema(map[string]any{"task_id": strParam("start_agent_task 返回的任务 ID"), "wait_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": maxControllerWaitSeconds}}, "task_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID string `json:"task_id"`
				Wait   int    `json:"wait_seconds"`
			}
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("任务参数无效"), nil
			}
			row, _, err := s.ownedAgentTask(ctx, args.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if args.Wait > 0 && !session.InSettlement(ctx) {
				_, _, err = s.waitControllerUpdates(ctx, row.ConversationID, []string{args.TaskID}, "", time.Duration(min(maxControllerWaitSeconds, args.Wait))*time.Second, false)
				if err != nil {
					return actool.Errorf("等待已取消或任务状态不可用"), nil
				}
			}
			row, err = s.m.pg.AgentTaskRun(row.TaskID)
			if err != nil {
				return actool.Errorf("读取任务关联失败"), nil
			}
			return s.agentTaskResult(row, true)
		}),
		wrTool("request_agent_task_review", "任务执行停止后，委派独立验收助手核对原验收条件和真实证据。收取委派结果后再 get_agent_task 汇总。需要纠正已结束的blocked/incomplete验收时可new_round=true发起新的只读验收轮次。", objSchema(map[string]any{"task_id": strParam("当前总控拥有的任务 ID"), "executor": map[string]any{"type": "string", "enum": []string{"agent", "native", "claude_sdk"}, "default": "agent"}, "new_round": map[string]any{"type": "boolean", "description": "显式重新验收，不恢复主执行任务；已通过或正在运行的验收不会重复创建"}}, "task_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID   string `json:"task_id"`
				Executor string `json:"executor"`
				NewRound bool   `json:"new_round"`
			}
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("验收参数无效"), nil
			}
			job, err := s.requestAgentTaskReview(ctx, args.TaskID, args.Executor, args.NewRound)
			if err != nil {
				return delegationFailure(err), nil
			}
			return jsonResult(job)
		}),
		wrTool("record_agent_task_review", "仅限正式任务关联的独立验收子会话。按实际任务与证据记录 accepted/incomplete/blocked。accepted 要求任务 done、目标已达成、引用本任务实际成功工具记录；需要采集时还必须有本任务流量。", objSchema(map[string]any{"verdict": map[string]any{"type": "string", "enum": []string{"accepted", "incomplete", "blocked"}}, "note": strParam("逐条核对验收条件的结论与限制"), "evidence_ids": map[string]any{"type": "array", "maxItems": 12, "items": map[string]any{"type": "integer"}}}, "verdict", "note", "evidence_ids"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				Verdict string  `json:"verdict"`
				Note    string  `json:"note"`
				IDs     []int64 `json:"evidence_ids"`
			}
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("验收参数无效"), nil
			}
			if err := s.recordAgentTaskReview(ctx, args.Verdict, args.Note, args.IDs); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"recorded": true, "verdict": args.Verdict, "effective_after": "reviewer_completed_and_result_collected"})
		}),
		wrTool("continue_agent_task", "对未完成的本会话任务补充明确纠正目标，保留原任务、事实、文件和记录继续执行；不能恢复用户手动暂停的任务。", objSchema(map[string]any{"task_id": strParam("当前总控拥有的任务 ID"), "feedback": strParam("依据验收记录的具体未完成项和纠正要求")}, "task_id", "feedback"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID   string `json:"task_id"`
				Feedback string `json:"feedback"`
			}
			if json.Unmarshal(raw, &args) != nil {
				return actool.Errorf("继续参数无效"), nil
			}
			if err := s.continueAgentTask(ctx, args.TaskID, args.Feedback); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			row, _, _ := s.ownedAgentTask(ctx, args.TaskID)
			return s.agentTaskResult(row, false)
		}),
		wrTool("stop_agent_task", "暂停本总控拥有的新任务并明确保存阻塞原因；不把停止标成验收通过，不操作其他任务。", objSchema(map[string]any{"task_id": strParam("当前总控拥有的任务 ID"), "reason": strParam("无法继续的具体原因与恢复条件")}, "task_id", "reason"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var args struct {
				TaskID string `json:"task_id"`
				Reason string `json:"reason"`
			}
			if json.Unmarshal(raw, &args) != nil || strings.TrimSpace(args.Reason) == "" {
				return actool.Errorf("需要具体阻塞原因"), nil
			}
			row, task, err := s.ownedAgentTask(ctx, args.TaskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if err = s.blockAgentTask(row, task, args.Reason); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			row, _, _ = s.ownedAgentTask(ctx, args.TaskID)
			return s.agentTaskResult(row, true)
		}),
	}
}

func (s *Server) startAgentTask(ctx context.Context, args startAgentTaskArgs) (*db.AgentTaskRun, error) {
	if args.ExecutionAgent == db.C2AgentKey {
		return nil, errors.New("C2本地联调使用受控会话委派入口")
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	caller, frame, err := s.delegationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if frame.Depth != 0 {
		return nil, errors.New("子助手不能创建新的正式任务，请交回总控")
	}
	if strings.TrimSpace(args.Goal) == "" || strings.TrimSpace(args.Scope) == "" || len(args.Goal) > 16000 || len(args.Scope) > 16000 || len(args.Description) > 2000 {
		return nil, errors.New("需要当前用户明确的目标和范围")
	}
	if args.ExecutionAgent == "" {
		args.ExecutionAgent = "worker"
	}
	if controllerTaskMode(caller) == "single" && args.ExecutionAgent == "worker" {
		args.ExecutionAgent = "pentest"
	}
	isAttackRole := args.ExecutionAgent == "worker" || args.ExecutionAgent == "pentest" || args.ExecutionAgent == "auth_logic_tester" || args.ExecutionAgent == "injection_tester" || args.ExecutionAgent == "client_xss_tester"
	record := isAttackRole
	if args.RecordTraffic != nil {
		record = *args.RecordTraffic
	}
	count, err := managedTaskWorkerCount(caller, args)
	if err != nil {
		return nil, err
	}
	input := &db.AgentTaskInput{ConversationID: caller.ID, RootRunID: frame.RunID, RequestKey: args.RequestKey, ExecutionAgent: args.ExecutionAgent, Acceptance: args.Acceptance, CaptureRequired: record, ExecutorAnalysisEnabled: controllerTaskMode(caller) == "collaborative" && isAttackRole, WorkflowEnabled: controllerTaskMode(caller) == "collaborative" && isAttackRole}
	if err = input.Validate(); err != nil {
		return nil, err
	}
	if input.WorkflowEnabled && len(db.ExecutionAcceptance(args.Acceptance)) == 0 {
		return nil, errors.New("请提供执行者可交付的具体工作和验收条件；总控独立验收及最终accepted在执行结束后处理")
	}
	engagementMode := ""
	if strings.TrimSpace(args.EngagementMode) != "" {
		engagementMode = agent.NormalizeEngagementMode(args.EngagementMode)
		if engagementMode == "" {
			return nil, errors.New("engagement_mode 仅支持 breach（打穿）或 src（挖洞）")
		}
	} else {
		engagementMode = agent.DetectEngagementMode(args.Goal + "\n" + args.Description + "\n" + args.Scope)
	}
	scopeMode := ""
	if strings.TrimSpace(args.ScopeMode) != "" {
		scopeMode = agent.NormalizeScopeMode(args.ScopeMode)
		if scopeMode == "" {
			return nil, errors.New("scope_mode 仅支持 autonomous（自主收集全部在范围资产）或 explicit（严格按给定资产范围执行）")
		}
	} else {
		scopeMode = agent.DetectScopeMode(args.Scope, args.Goal, args.Description)
	}
	description := args.Description + "\n【本次任务范围】\n" + args.Scope
	goal := args.Goal + "\n【必须核验的验收条件】\n- " + strings.Join(args.Acceptance, "\n- ")
	if dir := agent.EngagementModeTaskDirective(engagementMode); dir != "" && !strings.Contains(goal, "【作战模式：") {
		goal += "\n" + dir
	}
	if scopeDir := agent.ScopeModeTaskDirective(scopeMode); scopeDir != "" && !strings.Contains(goal, "【资产范围模式：") {
		goal += "\n" + scopeDir
	}
	stagedUploads := collectStageableTaskUploads(s.m.dir, s.convBusyKey(caller.ID), args.Description, args.Goal, args.Scope)
	if dir := stagedUploadsDirective(stagedUploadNames(stagedUploads)); dir != "" && !strings.Contains(goal, "【任务已同步上传附件】") {
		goal += "\n" + dir
	}
	if existing, err := s.m.pg.AgentTaskByRequest(caller.ID, args.RequestKey); err != nil {
		return nil, err
	} else if existing != nil {
		prior := s.m.ResolveTask(fmt.Sprint(existing.TaskID))
		if prior == nil || prior.Description != description || prior.Goal != goal || existing.ExecutionAgent != args.ExecutionAgent || existing.CaptureRequired != record || args.WorkerCount != nil && prior.WorkerCount != count {
			return nil, errors.New("该 request_key 已用于其他任务参数，请先查看原任务")
		}
		return existing, nil
	}
	if !s.engine.Ready() && !s.taskRuntimeAvailable(&Task{WorkerCount: count}, "planner", args.ExecutionAgent) {
		return nil, errors.New("模型执行环境尚未就绪")
	}
	if role, err := s.m.pg.GetAgentByKey(args.ExecutionAgent); err != nil || role == nil || !role.Enabled || role.Executor != "" && role.Executor != "native" {
		return nil, errors.New("此正式任务执行角色需要已启用的原生执行器；SDK 可用于总控或验收")
	}
	task, err := s.m.CreateTaskWithOptions(description, goal, db.TaskCreateOptions{Name: args.Description, WorkerCount: count, TimeoutSeconds: max(0, args.TimeoutSeconds), AgentTask: input})
	if err != nil {
		if existing, e := s.m.pg.AgentTaskByRequest(caller.ID, args.RequestKey); e == nil && existing != nil {
			prior := s.m.ResolveTask(fmt.Sprint(existing.TaskID))
			if prior == nil || prior.Description != description || prior.Goal != goal || existing.ExecutionAgent != args.ExecutionAgent || existing.CaptureRequired != record || args.WorkerCount != nil && prior.WorkerCount != count {
				return nil, errors.New("该 request_key 的并发请求参数不一致，请查看原任务")
			}
			return existing, nil
		}
		return nil, err
	}
	id, _ := strconv.ParseInt(task.ID, 10, 64)
	row, err := s.m.pg.AgentTaskRun(id)
	if err != nil {
		return nil, err
	}
	if err = s.prepareAgentTaskCapture(row); err != nil {
		_ = s.blockAgentTask(row, task, "采集准备失败："+err.Error())
		return s.m.pg.AgentTaskRun(id)
	}
	if err := ctx.Err(); err != nil {
		_ = s.blockAgentTask(row, task, "总控已取消，任务未启动")
		return s.m.pg.AgentTaskRun(id)
	}
	if len(stagedUploads) > 0 {
		stageTaskUploads(s.m.dir, task.ID, stagedUploads)
	}
	s.launchTask(task, args.Scope, managedTaskSeedFirst(args.ExecutionAgent, count))
	_, _ = s.m.pg.AppendConvActivity(caller.ID, db.Activity{Kind: "progress", Worker: caller.AgentKey, Summary: fmt.Sprintf("已创建正式任务 #%s，执行角色 %s；完成后需要独立验收", task.ID, args.ExecutionAgent)})
	return s.m.pg.AgentTaskRun(id)
}

func (s *Server) ownedAgentTask(ctx context.Context, id string) (*db.AgentTaskRun, *Task, error) {
	caller, frame, err := s.delegationCaller(ctx)
	if err != nil {
		return nil, nil, err
	}
	if frame.Depth != 0 {
		return nil, nil, errors.New("此任务控制入口仅供总控使用")
	}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return nil, nil, errors.New("任务 ID 无效")
	}
	row, err := s.m.pg.AgentTaskRun(n)
	if err != nil || row == nil || row.ConversationID != caller.ID {
		return nil, nil, errors.New("任务不属于当前总控会话")
	}
	task := s.m.ResolveTask(id)
	if task == nil {
		return nil, nil, errors.New("关联任务已不存在")
	}
	return row, task, nil
}

func (s *Server) prepareAgentTaskCapture(row *db.AgentTaskRun) error {
	if !row.CaptureRequired {
		return nil
	}
	if s.m.traffic == nil {
		return errors.New("采集存储不可用")
	}
	if row.CaptureBindingID != "" {
		if binding, err := s.m.traffic.CaptureBinding(row.CaptureBindingID); err == nil && binding.State == "active" {
			return nil
		}
		if resumed, err := s.m.traffic.ResumeCaptureBinding(row.CaptureBindingID); err == nil && resumed.State == "active" {
			return nil
		}
	}
	binding, err := s.m.traffic.CreateCaptureBinding(traffic.CaptureBinding{TaskID: row.TaskID, Platform: "browser", App: "managed-agent"})
	if err != nil {
		return err
	}
	_, err = s.m.pg.Exec(`UPDATE agent_task_runs SET capture_binding_id=$2,updated_at=now() WHERE task_id=$1`, row.TaskID, binding.ID)
	if err != nil {
		_ = s.m.traffic.StopCaptureBinding(binding.ID)
		return err
	}
	row.CaptureBindingID = binding.ID
	return nil
}

func (s *Server) ensureAgentTaskCapture(taskID string) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil
	}
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil
	}
	row, err := s.m.pg.AgentTaskRun(id)
	if err != nil || row == nil || !row.CaptureRequired {
		return err
	}
	return s.prepareAgentTaskCapture(row)
}

func (s *Server) taskProxy(id string) (string, string) {
	if s.m == nil || s.m.pg == nil {
		return "", ""
	}
	if bridge := s.tsecbench.Load(); bridge != nil {
		if address, cert, owned := bridge.taskCaptureProxy(id); owned {
			return address, cert
		}
	}
	n, _ := strconv.ParseInt(id, 10, 64)
	row, err := s.m.pg.AgentTaskRun(n)
	if err != nil {
		return "http://127.0.0.1:1", ""
	}
	if err == nil && row != nil && row.CaptureRequired {
		if s.m.traffic != nil && row.CaptureBindingID != "" {
			if b, e := s.m.traffic.CaptureBinding(row.CaptureBindingID); e == nil && b.State == "active" {
				return b.Address, s.m.traffic.CACertPath()
			}
		}
		// A missing required channel must not silently become direct traffic.
		return "http://127.0.0.1:1", ""
	}
	return s.m.ProxyAddr(), s.m.ProxyCACert()
}

func (s *Server) taskExecutionAgent(id string) string {
	if s.m == nil || s.m.pg == nil {
		return "worker"
	}
	n, _ := strconv.ParseInt(id, 10, 64)
	if row, err := s.m.pg.AgentTaskRun(n); err == nil && row != nil && db.IsTaskExecutionAgent(row.ExecutionAgent) {
		return row.ExecutionAgent
	}
	return "worker"
}

func (s *Server) agentTaskTrafficCount(id int64) (int, error) {
	if s.m.traffic == nil {
		return 0, nil
	}
	return s.m.traffic.CountTaskCaptureExchanges(id)
}

func (s *Server) agentTaskResult(row *db.AgentTaskRun, collect bool) (actool.Result, error) {
	if row == nil {
		return actool.Errorf("任务关联不存在"), nil
	}
	// Take the watch cursor BEFORE reading payloads. Changes arriving during
	// assembly remain newer than this lower bound and cannot be marked as seen.
	watch, err := s.controllerUpdateSnapshot(context.Background(), row.ConversationID, []string{fmt.Sprint(row.TaskID)})
	if err != nil {
		return actool.Errorf("读取任务变化游标失败"), nil
	}
	return s.agentTaskResultSince(row, collect, watch)
}

func (s *Server) agentTaskResultSince(row *db.AgentTaskRun, collect bool, watch controllerUpdateSnapshot) (actool.Result, error) {
	task := s.m.ResolveTask(fmt.Sprint(row.TaskID))
	if task == nil {
		return actool.Errorf("任务已不存在"), nil
	}
	state := task.lifecycleSnapshot()
	phase := "executing"
	if state.Queued {
		phase = "queued"
	} else if state.Paused {
		phase = "paused"
	} else if isTerminalStatus(state.Status) {
		phase = "awaiting_review"
	}
	reviewComplete := false
	if row.ReviewDelegationID != nil {
		job, err := s.m.pg.AgentDelegation(*row.ReviewDelegationID)
		reviewComplete = err == nil && job != nil && job.State == "completed" && job.Delivered
	}
	if row.ReviewVerdict == "accepted" && reviewComplete && state.Status == "done" && !state.Paused {
		phase = "accepted"
	} else if row.ReviewVerdict == "incomplete" && reviewComplete {
		phase = "needs_revision"
	} else if row.ReviewVerdict == "blocked" && (state.Paused || isTerminalStatus(state.Status)) {
		phase = "blocked"
	}
	if collect && phase == "accepted" && row.WorkflowEnabled {
		var outstanding int
		if err := s.m.pg.QueryRow(`SELECT count(*) FROM agent_task_steps WHERE task_id=$1 AND NOT auto_collected`, row.TaskID).Scan(&outstanding); err != nil {
			return actool.Errorf("读取流程收取状态失败"), nil
		}
		if outstanding > 0 {
			phase = "awaiting_workflow"
		}
	}
	if collect && (phase == "accepted" || phase == "blocked") {
		if row.CaptureBindingID != "" && s.m.traffic != nil {
			if err := s.m.traffic.StopCaptureBinding(row.CaptureBindingID); err != nil {
				return actool.Errorf("结果已保留，但采集通道收尾失败，请重试收取"), nil
			}
		}
		_, err := s.m.pg.Exec(`UPDATE agent_task_runs SET collected=true,updated_at=now() WHERE task_id=$1`, row.TaskID)
		if err != nil {
			return actool.Errorf("结果收取失败"), nil
		}
		row.Collected = true
	}
	count, err := s.agentTaskTrafficCount(row.TaskID)
	if err != nil {
		return actool.Errorf("读取任务流量失败"), nil
	}
	activity, _, err := task.Store.ActivityPage(db.ActivitySessionFilter{}, 0, 12)
	if err != nil {
		return actool.Errorf("读取任务执行记录失败"), nil
	}
	captureState := "disabled"
	if row.CaptureRequired {
		captureState = "unavailable"
		if s.m.traffic != nil && row.CaptureBindingID != "" {
			if binding, e := s.m.traffic.CaptureBinding(row.CaptureBindingID); e == nil {
				captureState = binding.State
			}
		}
	}
	nextGuidance := "执行停止后 request_agent_task_review；收取验收委派结果，再 get_agent_task。未通过则 continue_agent_task，阻塞时 stop_agent_task 并说明原因"
	if phase == "blocked" {
		nextGuidance = "任务已暂停并记录阻塞原因，请直接向用户汇报当前状态、已完成事实与恢复条件，无需发起独立验收"
	} else if phase == "accepted" {
		nextGuidance = "任务已独立验收通过并收取，可直接向用户汇总最终交付结果"
	}
	result := map[string]any{"task_id": fmt.Sprint(row.TaskID), "execution_agent": row.ExecutionAgent, "status": state.Status, "phase": phase, "paused": state.Paused, "acceptance": row.Acceptance, "traffic_count": count, "capture_required": row.CaptureRequired, "capture_state": captureState, "capture_ready": captureState == "active", "review_verdict": row.ReviewVerdict, "review_note": row.ReviewNote, "review_delegation_id": row.ReviewDelegationID, "evidence_ids": row.EvidenceIDs, "collected": row.Collected, "activity": activityDTOs(activity), "next": nextGuidance}
	result["status"] = s.resolvedTaskStatus(task)
	if s.engine != nil {
		result["planner_running"] = s.engine.PlannerRunning(task.ID)
		result["running_workers"] = s.engine.RunningWorkers(task.ID)
	}
	if execution, e := s.taskExecutionSnapshot(context.Background(), row, task); e == nil {
		result["execution"] = execution
	}
	materials, materialErr := s.controllerTaskMaterials(context.Background(), row, 0, 6)
	if materialErr != nil {
		return actool.Errorf("读取任务材料入口失败"), nil
	}
	result["materials"] = materials
	result["executor_analysis_enabled"] = row.ExecutorAnalysisEnabled
	workflow, workflowErr := s.taskWorkflowStatusView(context.Background(), row, task)
	if workflowErr != nil {
		return actool.Errorf("读取任务流程状态失败"), nil
	}
	result["workflow"] = workflow
	if row.WorkflowEnabled {
		result["execution_boundary"] = "执行图仅承载执行器可完成的成果。独立任务验收、phase=accepted与最终答复由Auto在执行停止后完成；专用报告使用同任务report步骤，避免重复派发。"
	}
	result["watch"] = map[string]any{"tool": "wait_agent_updates", "task_ids": []string{task.ID}, "cursor": watch.cursor(), "ready_result_ids": watch.readyResults(), "ready_step_ids": watch.ReadyStepIDs}
	receipts, receiptErr := s.m.pg.TaskFeedbackList(context.Background(), row.TaskID)
	if receiptErr != nil {
		return actool.Errorf("读取反馈回执失败"), nil
	}
	result["feedback_receipts"] = receipts
	if row.ExecutorAnalysisEnabled && !state.Paused && !isTerminalStatus(state.Status) {
		result["next"] = "执行者可按现场缺口请求JS/组件分析，结果同时回到你和原执行者。先收取 watch.ready_result_ids；核对 requested_by_intent_id、executor_collected 和真实工作包，避免重复分析。由Auto改变优先级并用有回执的反馈安排后续验证；原执行者继续独立工作并收取自己的结果。等待沿用 watch.cursor 调用 wait_agent_updates，详情用 get_agent_task(wait_seconds=0)。执行停止后独立验收。"
	}
	result["activity_window"] = "latest"
	if len(activity) > 0 {
		result["activity_cursor"] = activity[len(activity)-1].ID
	}
	identities, identityErr := s.identityStore().List(context.Background(), row.TaskID)
	if identityErr != nil {
		return actool.Errorf("读取任务身份状态失败"), nil
	}
	if len(identities) > 0 {
		refs := []map[string]any{}
		for _, p := range identities {
			refs = append(refs, map[string]any{"task_id": fmt.Sprint(row.TaskID), "profile_id": p.ID, "label": p.Label, "origin": p.Origin, "state": p.State, "subject": p.Subject, "role": p.Role, "valid_until": p.ValidUntil, "scope": "current_task_only"})
		}
		result["auth_profiles"] = refs
	}
	waits, waitErr := s.m.pg.ListAuthRequests(context.Background(), row.TaskID, 0, false)
	if waitErr != nil {
		return actool.Errorf("读取人工认证等待失败"), nil
	}
	if len(waits) > 0 {
		result["auth_requests"] = waits
		result["next"] = "正在等待用户处理认证卡片；不要重复登录、另建任务或分发原始凭据。校验成功会交回原执行，之后按同任务 profile_id 交接。"
	}
	if row.ExecutionAgent == "component_analyst" || row.ExecutionAgent == "js_analyst" {
		var records int
		if err := s.m.pg.QueryRow("SELECT count(*) FROM research_items WHERE task_id=$1", row.TaskID).Scan(&records); err != nil {
			return actool.Errorf("读取分析记录数量失败，请重试"), nil
		}
		result["analysis"] = map[string]any{"records": records, "reader": "get_agent_task_analysis", "handoff_to": "auto", "validation_role": "pentest", "next": "分页读取功能和 case 正文，收取分析后由 Auto 按当前授权规划验证；假设尚未验证不能称已确认漏洞"}
	}
	if row.WorkflowEnabled {
		if actions, ok := workflow["next_actions"].([]map[string]any); ok && len(actions) > 0 {
			result["next"] = "优先执行 workflow.next_actions：先 get_agent_task_step 收取已结束步骤；已确认漏洞缺报告时，由你 start_agent_task_step(kind=report)，可与执行器独立并行，不等待执行器替你生成报告。主执行停止且业务步骤结束后，再发起独立任务验收。"
		}
	}
	return jsonResult(result)
}

func (s *Server) requestAgentTaskReview(ctx context.Context, id, executor string, options ...bool) (*db.AgentDelegation, error) {
	s.managedTaskMu.Lock()
	defer s.managedTaskMu.Unlock()
	row, task, err := s.ownedAgentTask(ctx, id)
	if err != nil {
		return nil, err
	}
	if !isTerminalStatus(task.lifecycleSnapshot().Status) && !task.lifecycleSnapshot().Paused {
		return nil, errors.New("任务仍在执行，请先等待或明确暂停")
	}
	if row.WorkflowEnabled {
		view, e := s.taskWorkflowView(ctx, row, task)
		if e != nil {
			return nil, e
		}
		if view["active_steps"].(int) > 0 || view["pending_evidence_reviews"].(int) > 0 {
			return nil, errors.New("复现/报告或独立证据复核仍在执行，请等待真实结果后再验收")
		}
	}
	if row.ReviewDelegationID != nil {
		if job, err := s.m.pg.AgentDelegation(*row.ReviewDelegationID); err == nil && job != nil {
			newRound := len(options) > 0 && options[0]
			if job.State == "queued" || job.State == "running" || row.ReviewVerdict == "accepted" && job.State == "completed" || !newRound {
				return job, nil
			}
			if newRound {
				ctx, err = withDelegationRequest(ctx, fmt.Sprintf("review:%d:after:%d", row.TaskID, job.ID), map[string]any{"task_id": row.TaskID, "prior_review": job.ID})
				if err != nil {
					return nil, err
				}
			}
		}
	}
	criteria := row.Acceptance
	if row.WorkflowEnabled {
		criteria = db.ExecutionAcceptance(criteria)
	}
	instruction := fmt.Sprintf("【正式任务独立验收】task_id=%s。只读检查此任务，不访问目标、不读取平台文件、不创建任务。验收条件：\n- %s\n高效率核对原则（目标 6~10 步内完成验收，严禁低效关键词地毯式翻日志）：先用 get_agent_task_review_context（含完整清单和 review_evidence）与 list_task_findings/get_task_node_detail 直接核对漏洞证据与达成情况；仅在清单缺口时定向抽查 1~2 次 get_task_worker_trace 或 traffic_get，不要反复多次 search_task_worker_traces 搜近义词。任务结束不等于验收通过。证据核清后立即调用 record_agent_task_review(verdict,note,evidence_ids)，evidence_ids 引用本任务实际成功工具记录ID；缺材料记录 incomplete 或 blocked。然后给总控简短非空结论。", id, strings.Join(criteria, "\n- "))
	if row.WorkflowEnabled {
		instruction += "\n总控收尾规则：phase=accepted 是本次独立验收成功且总控收取后由平台产生的状态，不作为此前执行成果的前置条件。原始契约由 Auto 继续核对。"
		instruction += "\n先 get_agent_task_review_context 读完整交付清单，按需part=artifact读取文本产物。总控收取回执、专用报告/DOCX、截图和文件哈希均在该上下文中核对。结构化command/traffic快照按finding_id、版本和哈希关联独立证据复核，结合已有实际任务记录判断原验收条件。"
		instruction += "\nrecord_agent_task_review 的 evidence_ids 引用清单 review_evidence[].activity_id。完成核对后提交结论；同一轮会话正常结束前可以修正暂存结论，正常结束且总控收取后才生效。"
		instruction += "\n核对清单的original_goal和original_acceptance，执行阶段只负责execution_acceptance；报告等总控成果按steps/artifacts真实回执核对，不要求执行者重复生成。已提交结构化结论后简短总结即可，不反复读取没有变化的相同文件。"
	}
	frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext)
	return s.startAgentDelegation(ctx, "review_assistant", executor, instruction, nil, nil, func(job *db.AgentDelegation) error {
		_, err := s.m.pg.Exec(`UPDATE agent_task_runs SET root_run_id=$3,review_delegation_id=$2,review_verdict='pending',review_note='',collected=false,updated_at=now() WHERE task_id=$1`, row.TaskID, job.ID, frame.RunID)
		return err
	})
}

func (s *Server) recordAgentTaskReview(ctx context.Context, verdict, note string, ids []int64) error {
	if ctx.Err() != nil {
		return ctx.Err()
	}
	frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext)
	if frame == nil {
		return errors.New("需要关联的独立验收子会话")
	}
	child, err := s.m.pg.GetConversation(frame.ConversationID)
	if err != nil || child == nil || child.AgentKey != "review_assistant" {
		return errors.New("仅独立验收助手可以记录此结论")
	}
	job, err := s.m.pg.DelegationForChild(child.ID)
	if err != nil || job == nil || job.State != "running" {
		return errors.New("验收委派关联不存在")
	}
	var taskID int64
	if s.m.pg.QueryRow(`SELECT task_id FROM agent_task_runs WHERE review_delegation_id=$1 AND conversation_id=$2`, job.ID, job.ParentConversationID).Scan(&taskID) != nil {
		return errors.New("此验收会话未绑定正式任务")
	}
	if verdict != "accepted" && verdict != "incomplete" && verdict != "blocked" || strings.TrimSpace(note) == "" || len(note) > 16000 || len(ids) > 12 {
		return errors.New("验收结论无效")
	}
	task := s.m.ResolveTask(fmt.Sprint(taskID))
	if task == nil {
		return errors.New("验收任务已不存在")
	}
	for _, id := range ids {
		var valid bool
		if s.m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM activity WHERE id=$1 AND exploration_id=$2 AND kind='tool_result' AND NOT is_error)`, id, task.ExpID).Scan(&valid) != nil || !valid {
			return errors.New("验收证据需引用本任务实际成功工具记录的activity_id，请读取get_agent_task_review_context的review_evidence")
		}
	}
	if verdict == "accepted" {
		if task.lifecycleSnapshot().Status != "done" || len(ids) == 0 {
			return errors.New("执行未完成或没有可核验证据，不能验收通过")
		}
		if open, err := task.Store.HasOpenGoal(); err != nil || open {
			return errors.New("仍有未完成目标，不能验收通过")
		}
		var total, unmet int
		if s.m.pg.QueryRow(`SELECT count(*),count(*) FILTER(WHERE state<>'met') FROM exploration_nodes WHERE exploration_id=$1 AND kind='goal'`, task.ExpID).Scan(&total, &unmet) != nil || total == 0 || unmet > 0 {
			return errors.New("必须有已达成的任务目标，放弃或缺失目标不能当作验收通过")
		}
		row, err := s.m.pg.AgentTaskRun(taskID)
		if err != nil {
			return err
		}
		if count, err := s.agentTaskTrafficCount(taskID); err != nil || row.CaptureRequired && count == 0 {
			return errors.New("缺少本任务要求的采集流量，不能验收通过")
		}
		if row.WorkflowEnabled {
			_, artifacts, err := s.taskReviewManifest(ctx, row, task)
			if err != nil {
				return errors.New("交付清单不可用，不能验收通过")
			}
			for _, artifact := range artifacts {
				if !artifact.Exists || artifact.SHA256 == "" || artifact.IntegrityStatus == "mismatch" || artifact.DOCXValid != nil && !*artifact.DOCXValid {
					return errors.New("已声明交付的文件缺失或校验不一致，请读取 get_agent_task_review_context 核对后处理")
				}
			}
		}
	}
	evidence, _ := json.Marshal(ids)
	changed, err := s.m.pg.Exec(`UPDATE agent_task_runs SET review_verdict=$2,review_note=$3,evidence_ids=$4,collected=false,updated_at=now() WHERE task_id=$1 AND review_delegation_id=$5 AND (review_verdict='pending' OR workflow_enabled) AND EXISTS(SELECT 1 FROM agent_delegations d WHERE d.id=$5 AND d.state='running')`, taskID, verdict, note, evidence, job.ID)
	if err != nil {
		return err
	}
	if count, _ := changed.RowsAffected(); count != 1 {
		return errors.New("验收已封存或任务已停止，不能覆盖原结论")
	}
	return nil
}

func (s *Server) continueAgentTask(ctx context.Context, id, feedback string) error {
	row, task, err := s.ownedAgentTask(ctx, id)
	if err != nil {
		return err
	}
	if strings.TrimSpace(feedback) == "" || len(feedback) > 16000 {
		return errors.New("需要具体纠正要求")
	}
	state := task.lifecycleSnapshot()
	if state.Paused && state.PauseReason == "paused_by_user" {
		return errors.New("任务由用户手动暂停，不自动恢复")
	}
	if row.ReviewDelegationID != nil {
		job, _ := s.m.pg.AgentDelegation(*row.ReviewDelegationID)
		if job != nil && (job.State == "queued" || job.State == "running") {
			return errors.New("独立验收仍在运行，请先收取结果")
		}
	}
	if err = s.prepareAgentTaskCapture(row); err != nil {
		return err
	}
	if _, err = task.Store.AddGoal(map[string]any{"text": "原验收条件仍有效。纠正未完成项：" + feedback, "vulnclass": ""}, "controller_revision"); err != nil {
		return err
	}
	frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext)
	_, err = s.m.pg.Exec(`UPDATE agent_task_runs SET root_run_id=$2,review_verdict='pending',review_note='',review_delegation_id=NULL,evidence_ids='[]',collected=false,updated_at=now() WHERE task_id=$1`, row.TaskID, frame.RunID)
	if err != nil {
		return err
	}
	s.taskAgentMu.Lock()
	delete(s.taskAgents, id)
	s.taskAgentMu.Unlock()
	task.NotifyGoal([]string{feedback})
	if state.Paused || isTerminalStatus(state.Status) {
		_, err = s.admitTask(task, "resume")
	}
	return err
}

func (s *Server) blockAgentTask(row *db.AgentTaskRun, task *Task, reason string) error {
	if !isTerminalStatus(task.lifecycleSnapshot().Status) {
		if _, err := s.applyTaskControlWithCause(task, "pause", agent.AbortPausedByOrchestrator); err != nil {
			return err
		}
	}
	if row.ReviewDelegationID != nil {
		if job, err := s.m.pg.AgentDelegation(*row.ReviewDelegationID); err == nil && job != nil {
			s.chatMu.Lock()
			cancel := s.chatCancel[s.convBusyKey(job.ChildConversationID)]
			s.chatMu.Unlock()
			if cancel != nil {
				cancel(agent.AbortChatStoppedByUser)
			}
		}
	}
	_, err := s.m.pg.Exec(`UPDATE agent_task_runs SET review_verdict='blocked',review_note=$2,collected=false,updated_at=now() WHERE task_id=$1`, row.TaskID, reason)
	if err == nil && row.CaptureBindingID != "" && s.m.traffic != nil {
		err = s.m.traffic.StopCaptureBinding(row.CaptureBindingID)
	}
	return err
}

func (s *Server) managedTaskStopCheck(frame *delegationContext) ([]string, error) {
	if pending, err := s.workflowStopCheck(frame); err != nil || len(pending) > 0 {
		return pending, err
	}
	rows, err := s.m.pg.AgentTaskRuns(frame.ConversationID)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.RootRunID != frame.RunID {
			continue
		}
		if !row.Collected {
			return []string{fmt.Sprintf("正式任务 #%d 尚未完成闭环。调用 get_agent_task 查看；执行结束后 request_agent_task_review，收取独立验收结果再 get_agent_task。未通过需继续纠正或明确 stop_agent_task 记录阻塞，不能直接结束。", row.TaskID)}, nil
		}
	}
	return nil, nil
}

func (s *Server) seedManagedTaskTools() error {
	publish := s.publishMaterialAnalysisTool()
	publishSchema, _ := json.Marshal(publish.Spec().Parameters)
	if err := s.m.pg.SeedTool(publish.Spec().Name, publish.Spec().Description, publishSchema, json.RawMessage(`["js_analyst","component_analyst"]`)); err != nil {
		return err
	}
	for _, jsTool := range []actool.Tool{s.inspectJSMaterialTool(), s.analyzeJSFilesTool()} {
		jsSchema, _ := json.Marshal(jsTool.Spec().Parameters)
		if err := s.m.pg.SeedTool(jsTool.Spec().Name, jsTool.Spec().Description, jsSchema, json.RawMessage(`["js_analyst"]`)); err != nil {
			return err
		}
	}
	// Add the new enum member while retaining edited descriptions and bindings.
	if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,'{properties,part,enum}',(schema#>'{properties,part,enum}')||'"bundle"'::jsonb) WHERE key='inspect_js_material' AND jsonb_typeof(schema#>'{properties,part,enum}')='array' AND NOT((schema#>'{properties,part,enum}')?'bundle')`); err != nil {
		return err
	}
	for _, tool := range s.delegationTools() {
		if tool.Spec().Name != "get_agent_result" {
			continue
		}
		properties, _ := tool.Spec().Parameters["properties"].(map[string]any)
		for _, key := range []string{"analysis_offset", "analysis_length", "analysis_snapshot_sha256"} {
			value, _ := json.Marshal(properties[key])
			if err := s.m.pg.EnsureToolParameter("get_agent_result", key, value); err != nil {
				return err
			}
		}
	}
	if err := s.seedTaskWorkflowTools(); err != nil {
		return err
	}
	for _, tool := range s.managedTaskTools() {
		bindings := json.RawMessage(`["auto","claude_sdk"]`)
		if tool.Spec().Name == "record_agent_task_review" || tool.Spec().Name == "get_agent_task_review_context" {
			bindings = json.RawMessage(`["review_assistant"]`)
		}
		if tool.Spec().Name == "ack_agent_task_feedback" {
			bindings = json.RawMessage(`["worker","pentest","js_analyst","component_analyst","auth_logic_tester","injection_tester","client_xss_tester"]`)
		}
		schema, _ := json.Marshal(tool.Spec().Parameters)
		if err := s.m.pg.SeedTool(tool.Spec().Name, tool.Spec().Description, schema, bindings); err != nil {
			return err
		}
	}
	if err := s.m.pg.EnsureToolParameter("start_agent_task", "worker_count", json.RawMessage(`{"type":"integer","minimum":1,"maximum":50,"description":"仅新任务执行槽数；省略遵守会话选择，单体/JS/组件正式任务仅1。多槽需规划互不重叠的意图，不复制同一目标。"}`)); err != nil {
		return err
	}
	if err := s.m.pg.EnsureToolParameter("start_agent_task", "engagement_mode", json.RawMessage(`{"type":"string","enum":["breach","src"],"description":"作战模式（可选）：breach=打穿直入内网（外网突破后凭据收割、内网探测与横向纵深，不套用SRC点到为止限制）；src=SRC挖洞（严格走绑定的SRC红线Skill，最小无害PoC即停，禁止横向进内网）"}`)); err != nil {
		return err
	}
	if err := s.m.pg.EnsureToolParameter("start_agent_task", "scope_mode", json.RawMessage(`{"type":"string","enum":["autonomous","explicit"],"description":"资产范围模式（可选）：autonomous=宽泛企业/SRC目标，未限定具体域名/URL/IP，需由任务引擎先自主收集官方在范围全部可收资产再挖洞；explicit=用户已明确给定具体域名/子域/URL/IP/产品范围，严格在给定范围内执行不越界"}`)); err != nil {
		return err
	}
	if !s.m.pg.GetBool("start_agent_task_execution_enum_v2", false) {
		execEnum := `{"type":"string","enum":["worker","pentest","js_analyst","component_analyst","auth_logic_tester","injection_tester","client_xss_tester"],"description":"执行角色：worker（默认多槽协同）、pentest（独立渗透）、js_analyst/component_analyst（材料分析）、auth_logic_tester/injection_tester/client_xss_tester（专项攻击）"}`
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,'{properties,execution_agent}',$1::jsonb) WHERE key='start_agent_task' AND schema IS NOT NULL`, execEnum); err != nil {
			return err
		}
		_ = s.m.pg.SetBool("start_agent_task_execution_enum_v2", true)
	}
	for key, definition := range map[string]json.RawMessage{"work_key": json.RawMessage(`{"type":"string","maxLength":120,"description":"稳定工作标识；重试复用，新的工作轮次使用新标识"}`), "depends_on": json.RawMessage(`{"type":"array","maxItems":8,"items":{"type":"integer","minimum":1},"description":"本任务已经存在的前置意图ID；全部完成才可领取"}`)} {
		if err := s.m.pg.EnsureToolParameter("add_intent", key, definition); err != nil {
			return err
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,'{properties,intents,items,properties}',COALESCE(schema#>'{properties,intents,items,properties}','{}'::jsonb)||jsonb_build_object($1::text,$2::jsonb)) WHERE key='add_intent' AND schema#>'{properties,intents,items}' IS NOT NULL AND NOT(COALESCE(schema#>'{properties,intents,items,properties}','{}'::jsonb)?$1::text)`, key, string(definition)); err != nil {
			return err
		}
	}
	collectSchema, _ := json.Marshal(map[string]any{"type": "boolean", "default": true, "description": "默认优先返回一页已完成交付，读全才记回执；false仅观察"})
	if err := s.m.pg.EnsureToolParameter("wait_agent_updates", "collect_ready", collectSchema); err != nil {
		return err
	}
	originSchema, _ := json.Marshal(map[string]any{"type": "integer", "minimum": 1, "description": "可选绑定本任务当前运行意图；只有一个明确意图时自动关联"})
	if err := s.m.pg.EnsureToolParameter("delegate_task_analysis", "executor_intent_id", originSchema); err != nil {
		return err
	}
	newRoundSchema, _ := json.Marshal(map[string]any{"type": "boolean", "description": "显式重新发起已结束的未通过验收；保留主任务及历史验收记录"})
	if err := s.m.pg.EnsureToolParameter("request_agent_task_review", "new_round", newRoundSchema); err != nil {
		return err
	}
	for _, key := range []string{"delegate_task_analysis", "request_task_analysis"} {
		if err := s.m.pg.EnsureToolParameter(key, "new_round", json.RawMessage(`{"type":"boolean","description":"检查原交付后明确重新分析，同时提供新的稳定request_key；普通重试复用既有分析"}`)); err != nil {
			return err
		}
	}
	keySchema, _ := json.Marshal(strParam("可选稳定重试标识；相同标识与内容只提交一次，变更工作需用新标识"))
	for _, tool := range s.executorAnalysisTools() {
		schema, _ := json.Marshal(tool.Spec().Parameters)
		if err := s.m.pg.SeedTool(tool.Spec().Name, tool.Spec().Description, schema, json.RawMessage(`["worker","pentest"]`)); err != nil {
			return err
		}
	}
	for _, key := range []string{"delegate_agent", "delegate_task_analysis", "steer_agent_task"} {
		if err := s.m.pg.EnsureToolParameter(key, "request_key", keySchema); err != nil {
			return err
		}
	}
	for _, definition := range traffic.SeedToolMetas() {
		schema, _ := json.Marshal(definition.Spec().Parameters)
		if err := s.m.pg.SeedTool(definition.Spec().Name, definition.Spec().Description, schema, json.RawMessage(`["worker"]`)); err != nil {
			return err
		}
	}
	if !s.m.pg.GetBool("managed_pentest_task_tools_v2", false) {
		if err := s.m.pg.AddAgentToToolBinding("pentest", []string{"record_fact", "get_investigation_progress", "save_investigation_progress", "traffic_search", "traffic_get", "traffic_blob"}); err != nil {
			return err
		}
		if err := s.m.pg.SetBool("managed_pentest_task_tools_v2", true); err != nil {
			return err
		}
	}
	if !s.m.pg.GetBool("wait_seconds_max_120_v1", false) {
		for _, toolKey := range []string{"wait_agent_updates", "wait_agent_result", "get_agent_task", "get_task_analysis_result", "get_task_analysis_results", "get_agent_task_step", "get_requested_task_step"} {
			if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,'{properties,wait_seconds,maximum}','120'::jsonb) WHERE key=$1 AND COALESCE((schema#>>'{properties,wait_seconds,maximum}')::int,0)<=20`, toolKey); err != nil {
				return err
			}
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,'{properties,wait_seconds,default}','90'::jsonb), description=replace(description,'最多20秒','默认90秒，最多120秒；有进展立即提前返回') WHERE key='wait_agent_updates' AND COALESCE((schema#>>'{properties,wait_seconds,default}')::int,0)<=20`); err != nil {
			return err
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,'{properties,wait_seconds,default}','60'::jsonb), description=replace(description,'最多 20 秒','默认 60 秒，单次最多 120 秒；完成后立即提前返回') WHERE key='wait_agent_result' AND COALESCE((schema#>>'{properties,wait_seconds,default}')::int,0)<=20`); err != nil {
			return err
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET schema=jsonb_set(schema,'{properties,wait_seconds,default}','60'::jsonb), description=replace(description,'最多20秒','最多120秒（默认60秒，完成即提前返回）') WHERE key='get_task_analysis_results' AND COALESCE((schema#>>'{properties,wait_seconds,default}')::int,0)<=20`); err != nil {
			return err
		}
		if _, err := s.m.pg.Exec(`UPDATE tools SET description=replace(description,'最多20秒','最多120秒') WHERE key IN('get_agent_task','get_task_analysis_result')`); err != nil {
			return err
		}
		if err := s.m.pg.SetBool("wait_seconds_max_120_v1", true); err != nil {
			return err
		}
	}
	return nil
}
