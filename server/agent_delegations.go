package server

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"lansu/agent"
	"lansu/db"
	"lansu/intercept"
	"xbai/llm"
	"xbai/session"
	actool "xbai/tool"
	"xbai/transcript"
)

type delegationContextKey struct{}
type delegationContext struct {
	RunContext             context.Context
	ConversationID, RootID int64
	RunID                  string
	Depth                  int
	Ancestors              []string
}

func (s *Server) prepareDelegationContext(ctx context.Context, c *db.Conversation) context.Context {
	frame := &delegationContext{ConversationID: c.ID, RootID: c.ID, RunID: transcript.NewID(), Ancestors: []string{c.AgentKey}}
	if s.m != nil && s.m.pg != nil {
		if job, err := s.m.pg.DelegationForChild(c.ID); err == nil && job != nil {
			if job.AnalysisTaskID != nil {
				ctx = agent.WithMaterialAnalysis(ctx)
			}
			frame.RootID, frame.RunID, frame.Depth = job.RootConversationID, job.RootRunID, job.Depth
			frame.Ancestors = append([]string{}, c.AgentKey)
			parent := job.ParentConversationID
			for i := 0; i < 3 && parent > 0; i++ {
				if conv, e := s.m.pg.GetConversation(parent); e == nil && conv != nil {
					frame.Ancestors = append(frame.Ancestors, conv.AgentKey)
				}
				up, e := s.m.pg.DelegationForChild(parent)
				if e != nil || up == nil {
					break
				}
				parent = up.ParentConversationID
			}
			ctx = agent.WithExecutorOverride(ctx, job.Executor)
		}
	}
	if frame.Depth == 0 && (c.AgentKey == "auto" || c.AgentKey == "claude_sdk") && s.m != nil && s.m.pg != nil {
		ctx = agent.WithControllerTaskMode(ctx, controllerTaskMode(c))
		if budget, err := s.m.pg.AgentDelegationBudget(frame.RootID, frame.RunID); err == nil {
			if raw, err := json.Marshal(budget); err == nil {
				ctx = agent.WithDelegationBudgetSnapshot(ctx, string(raw))
			}
		}
	}
	frame.RunContext = ctx
	return context.WithValue(ctx, delegationContextKey{}, frame)
}
func (s *Server) delegationCaller(ctx context.Context) (*db.Conversation, *delegationContext, error) {
	frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext)
	if frame == nil {
		return nil, nil, fmt.Errorf("Agent 委派需要运行中的父会话")
	}
	c, err := s.m.pg.GetConversation(frame.ConversationID)
	if err != nil || c == nil {
		return nil, nil, fmt.Errorf("父会话不存在")
	}
	row, err := s.m.pg.GetTool("delegate_agent")
	if err != nil || row == nil || !row.Enabled || !contains(row.Agents, c.AgentKey) {
		return nil, nil, fmt.Errorf("当前 Agent 未获准委派")
	}
	return c, frame, nil
}
func delegateRoleAllowed(a *db.Agent) bool {
	return a != nil && a.Enabled && a.Delegatable && a.Role == "assistant" && a.Key != "credential_processor"
}

func (s *Server) delegationTools() []actool.Tool {
	return []actool.Tool{
		roTool("list_delegation_agents", "列出当前允许委派的 Agent、角色默认执行器和用户选择的下游执行器。先确认目标再提交委派；native 为自研执行器，claude_sdk 为官方 SDK。", objSchema(map[string]any{}), func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			c, frame, err := s.delegationCaller(ctx)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			rows, err := s.m.pg.ListAgents()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			items := []map[string]any{}
			for _, a := range rows {
				if delegateRoleAllowed(a) && a.Key != c.AgentKey && (a.Key != db.C2AgentKey || s.c2Available()) {
					items = append(items, map[string]any{"key": a.Key, "name": a.Name, "executor": a.Executor, "llm_profile_id": a.LLMProfileID})
				}
			}
			budget, err := s.m.pg.AgentDelegationBudget(frame.RootID, frame.RunID)
			if err != nil {
				return actool.Errorf("读取委派额度失败，请重试查询"), nil
			}
			limits := s.currentCoordinationLimits()
			return jsonResult(map[string]any{"agents": items, "selected_executor": c.DelegationExecutor, "task_mode": controllerTaskMode(c), "budget": budget, "concurrency": limits, "budget_rule": "只计运行、排队和未收取结果；完成并收取后释放名额，不限制历史累计次数"})
		}),
		wrTool("delegate_agent", "委派一个明确子任务，立即返回委派 ID。目标只限已允许委派的 Agent；可选 native 自研或 claude_sdk 官方 SDK，用户已指定执行器时优先遵守。输入文件从父工作目录复制到子目录 inputs/，要求交付的 output_files 会复制回父目录 delegations/<id>/。提交后用 wait_agent_result/get_agent_result 读取结果，再在当前会话汇总，不得只派发就结束。", objSchema(map[string]any{"request_key": strParam("可选稳定重试标识；省略时同一回合按角色、输入文件内容及要求自动去重"), "agent_key": strParam("list_delegation_agents 返回的 key"), "instruction": strParam("明确目标、范围、验收和产物路径"), "executor": map[string]any{"type": "string", "enum": []string{"agent", "native", "claude_sdk"}, "default": "agent"}, "input_files": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "output_files": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}}, "agent_key", "instruction"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			var req struct {
				RequestKey  string   `json:"request_key"`
				AgentKey    string   `json:"agent_key"`
				Instruction string   `json:"instruction"`
				Executor    string   `json:"executor"`
				InputFiles  []string `json:"input_files"`
				OutputFiles []string `json:"output_files"`
			}
			if json.Unmarshal(raw, &req) != nil {
				return actool.Errorf("委派参数无效"), nil
			}
			ctx, err := s.ordinaryDelegationRequest(ctx, req.RequestKey, req.AgentKey, req.Executor, req.Instruction, req.InputFiles, req.OutputFiles)
			if err != nil {
				return delegationFailure(err), nil
			}
			job, err := s.startAgentDelegation(ctx, req.AgentKey, req.Executor, req.Instruction, req.InputFiles, req.OutputFiles)
			if err != nil {
				return delegationFailure(err), nil
			}
			return s.delegationResult(ctx, job)
		}),
		roTool("get_agent_result", "读取本会话委派状态和结果。JS交付返回analysis_page；同一delegation_id重复调用并省略analysis_offset会自动续读，错误或跳页偏移自动纠正到首个未读位置。complete=true才标记总控已收取；不要混用不同委派的游标。", objSchema(map[string]any{"delegation_id": map[string]any{"type": "integer"}, "analysis_offset": map[string]any{"type": "integer", "minimum": 0, "description": "可省略，按该委派已保存的阅读进度自动续读"}, "analysis_length": map[string]any{"type": "integer", "minimum": 4, "maximum": 8192}, "analysis_snapshot_sha256": strParam("JS结构化结果分页快照")}, "delegation_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			return s.readAgentResultTool(ctx, raw, false)
		}),
		roTool("wait_agent_result", "等待委派结果（默认 60 秒，单次最多 120 秒；完成后立即提前返回）。仍在执行可继续等待；结束后核对 state/result/artifacts/error 再汇总。", objSchema(map[string]any{"delegation_id": map[string]any{"type": "integer"}, "wait_seconds": map[string]any{"type": "integer", "minimum": 0, "maximum": maxControllerWaitSeconds, "default": defaultDelegationWaitSeconds}}, "delegation_id"), func(ctx context.Context, raw json.RawMessage) (actool.Result, error) {
			return s.readAgentResultTool(ctx, raw, true)
		}),
	}
}

func delegationFailure(err error) actool.Result {
	var capacity *db.DelegationCapacityError
	if errors.As(err, &capacity) {
		data, _ := json.Marshal(map[string]any{"error": "delegation_backlog_full", "retryable_after_collection": true, "budget": capacity.Budget, "next_action": "先对 awaiting_result_ids 调用 get_agent_result 收取结果释放名额；若只有 active_ids，调用 wait_agent_result 等待并收取。不要重复新建，也不要把配额满说成任务完成。"})
		return actool.Errorf(string(data))
	}
	return actool.Errorf(err.Error())
}

func (s *Server) delegationResult(ctx context.Context, job *db.AgentDelegation) (actool.Result, error) {
	data, err := json.Marshal(job)
	if err != nil {
		return actool.Errorf("委派结果编码失败"), nil
	}
	var result map[string]any
	if json.Unmarshal(data, &result) != nil {
		return actool.Errorf("委派结果编码失败"), nil
	}
	if frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext); frame != nil {
		if budget, err := s.m.pg.AgentDelegationBudget(frame.RootID, frame.RunID); err == nil {
			result["budget"] = budget
		}
		ids := []string{}
		if job.AnalysisTaskID != nil {
			ids = append(ids, fmt.Sprint(*job.AnalysisTaskID))
		}
		if snapshot, err := s.controllerUpdateSnapshot(ctx, frame.ConversationID, ids); err == nil && !session.InSettlement(ctx) {
			result["watch"] = map[string]any{"tool": "wait_agent_updates", "task_ids": ids, "cursor": snapshot.cursor(), "ready_result_ids": snapshot.readyResults(), "tasks": snapshot.Tasks, "refresh_task_ids": ids, "next": "原任务进度与材料请用 get_agent_task(wait_seconds=0) 读取，再使用其 watch 游标继续监督。"}
		}
	}
	return jsonResult(result)
}

func (s *Server) readAgentResultTool(ctx context.Context, raw json.RawMessage, wait bool) (actool.Result, error) {
	c, _, err := s.delegationCaller(ctx)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	var req struct {
		ID               int64  `json:"delegation_id"`
		Wait             *int   `json:"wait_seconds"`
		AnalysisOffset   *int   `json:"analysis_offset"`
		AnalysisLength   int    `json:"analysis_length"`
		AnalysisSnapshot string `json:"analysis_snapshot_sha256"`
	}
	if json.Unmarshal(raw, &req) != nil || req.ID <= 0 || req.AnalysisOffset != nil && *req.AnalysisOffset < 0 || req.AnalysisLength < 0 || req.AnalysisLength > 8192 || req.AnalysisLength > 0 && req.AnalysisLength < 4 {
		return actool.Errorf("委派 ID 无效"), nil
	}
	seconds := 0
	if wait {
		seconds = defaultDelegationWaitSeconds
		if req.Wait != nil {
			seconds = max(0, min(maxControllerWaitSeconds, *req.Wait))
		}
	}
	started := time.Now()
	deadline := started.Add(time.Duration(seconds) * time.Second)
	for {
		s.reconcilePendingDelegationFinishes(ctx)
		job, e := s.m.pg.AgentDelegation(req.ID)
		if e != nil || job == nil || job.ParentConversationID != c.ID && job.RootConversationID != c.ID {
			return actool.Errorf("当前会话没有该委派"), nil
		}
		if job.State != "queued" && job.State != "running" {
			if job.State == "completed" && job.AgentKey == "js_analyst" {
				if m, _, e := s.jsManifest(job); e != nil {
					return actool.Errorf("JS清单不可用"), nil
				} else if m != nil {
					offset := -1
					if req.AnalysisOffset != nil {
						offset = *req.AnalysisOffset
					}
					return s.jsAnalysisResultPage(ctx, job, offset, req.AnalysisLength, req.AnalysisSnapshot)
				}
			}
			if err := s.m.pg.DeliverAgentDelegation(job.ID); err != nil {
				return actool.Errorf("委派已结束，但结果收取未保存，请重试 get_agent_result；不要宣称已收取或释放名额"), nil
			}
			job.Delivered = true
			return s.delegationResult(ctx, job)
		}
		if !time.Now().Before(deadline) {
			return s.delegationResult(ctx, job)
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
}

func (s *Server) startAgentDelegation(ctx context.Context, key, executor, instruction string, inputs, outputs []string, prepare ...func(*db.AgentDelegation) error) (*db.AgentDelegation, error) {
	c, frame, err := s.delegationCaller(ctx)
	if err != nil {
		return nil, err
	}
	if strings.TrimSpace(instruction) == "" || len(instruction) > 60000 {
		return nil, fmt.Errorf("请提供至多 60000 字节的明确委派指令")
	}
	target, err := s.m.pg.GetAgentByKey(key)
	if key == db.C2AgentKey && !s.c2Available() {
		return nil, errors.New("C2 Agent开关关闭或本地适配器未配置，不分派此角色")
	}
	if err != nil || !delegateRoleAllowed(target) {
		return nil, fmt.Errorf("目标 Agent 不允许直接委派；任务角色请通过创建任务运行")
	}
	for _, ancestor := range frame.Ancestors {
		if ancestor == key {
			return nil, fmt.Errorf("禁止循环或自我委派")
		}
	}
	if frame.Depth >= 1 {
		return nil, fmt.Errorf("子任务不能继续委派，请把拆分建议交回总控")
	}
	if executor == "" {
		executor = "agent"
	}
	if executor != "agent" && executor != "native" && executor != "claude_sdk" {
		return nil, fmt.Errorf("未知执行器")
	}
	if preference := c.DelegationExecutor; preference != "" && preference != "agent" {
		if executor != "agent" && executor != preference {
			return nil, fmt.Errorf("请遵守用户选择的下游执行器 %s", preference)
		}
		executor = preference
	}
	if executor == "agent" {
		executor = target.Executor
	}
	if executor == "" {
		executor = "native"
	}
	if executor == "claude_sdk" {
		if err = s.validateClaudeSDKRuntime(); err != nil {
			return nil, err
		}
	}
	inputLimit := 32
	if request, ok := ctx.Value(delegationRequestKey{}).(db.DelegationRequest); ok && key == "js_analyst" && request.AnalysisTaskID != nil {
		inputLimit = 256
	}
	if len(inputs) > inputLimit || len(outputs) > 32 {
		return nil, fmt.Errorf("输入和输出各最多 32 个文件")
	}
	parentDir := filepath.Join(s.m.dir, "sessions", s.convBusyKey(c.ID))
	for _, name := range append(append([]string{}, inputs...), outputs...) {
		if _, e := delegationLocalPath(parentDir, name); e != nil {
			return nil, e
		}
	}
	request, _ := ctx.Value(delegationRequestKey{}).(db.DelegationRequest)
	job, err := s.m.pg.CreateAgentDelegation(ctx, c.ID, frame.RootID, frame.RunID, frame.Depth+1, key, executor, instruction, inputs, outputs, request)
	if err != nil {
		return nil, err
	}
	if job.Reused {
		return job, nil
	}
	for _, beforeRun := range prepare {
		if err = beforeRun(job); err != nil {
			_ = s.finishAgentDelegation(job.ID, "failed", "", "委派关联准备失败", nil)
			return nil, err
		}
	}
	childDir := filepath.Join(s.m.dir, "sessions", s.convBusyKey(job.ChildConversationID))
	if err = os.MkdirAll(childDir, 0700); err != nil {
		_ = s.finishAgentDelegation(job.ID, "failed", "", err.Error(), nil)
		return s.m.pg.AgentDelegation(job.ID)
	}
	for _, name := range inputs {
		rel, _ := delegationLocalPath(parentDir, name)
		if _, err = copyDelegationFile(parentDir, rel, childDir, filepath.Join("inputs", rel)); err != nil {
			_ = s.finishAgentDelegation(job.ID, "failed", "", "输入文件交接失败: "+err.Error(), nil)
			return s.m.pg.AgentDelegation(job.ID)
		}
	}
	child, err := s.m.pg.GetConversation(job.ChildConversationID)
	if err != nil || child == nil {
		_ = s.finishAgentDelegation(job.ID, "failed", "", "子会话创建失败", nil)
		return nil, fmt.Errorf("子会话创建失败")
	}
	// Derive the child execution context from server lifecycle rather than the
	// parent turn's context so a parent turn exiting on max_turns/timeout does
	// not kill in-flight children; explicit user stop/delete on the parent still
	// propagates cancellation immediately via AfterFunc.
	childBase := s.ctx
	if childBase == nil {
		childBase = context.Background()
	}
	childCtx, cancel := context.WithCancelCause(intercept.WithConvID(childBase, child.ID))
	stopParentWatch := func() bool { return false }
	if frame.RunContext != nil {
		stopParentWatch = context.AfterFunc(frame.RunContext, func() {
			if parentStoppedByUser(frame.RunContext) {
				cancel(context.Cause(frame.RunContext))
			}
		})
	}
	childCtx = intercept.WithReviewContext(childCtx, childDir, intercept.ReviewBackground{})
	busyKey := s.convBusyKey(child.ID)
	s.chatMu.Lock()
	s.chatBusy[busyKey] = true
	if s.chatQueued == nil {
		s.chatQueued = make(map[string]bool)
	}
	if s.chatFinalizing == nil {
		s.chatFinalizing = make(map[string]bool)
	}
	s.chatQueued[busyKey] = true
	s.chatFinalizing[busyKey] = true
	s.chatCancel[busyKey] = cancel
	s.chatMu.Unlock()
	_, _ = s.m.pg.AppendConvActivity(child.ID, db.Activity{Kind: "intent", Worker: key, Summary: firstLine(instruction, 200), Detail: instruction})
	_, _ = s.m.pg.AppendConvActivity(child.ID, db.Activity{Kind: "progress", Worker: key, Summary: "已排队，等待全局及本会话的协作执行名额"})
	go func() {
		defer func() {
			s.chatMu.Lock()
			delete(s.chatFinalizing, busyKey)
			s.chatMu.Unlock()
		}()
		defer stopParentWatch()
		release, slotErr := s.acquireDelegationSlot(childCtx, frame.RootID)
		if slotErr != nil {
			_ = s.finishAgentDelegation(job.ID, "cancelled", "", "父会话已停止", nil)
			s.chatMu.Lock()
			s.clearConversationRunLocked(busyKey)
			s.chatMu.Unlock()
			cancel(agent.AbortChatStoppedByUser)
			return
		}
		defer release()
		if childCtx.Err() != nil || key == db.C2AgentKey && !s.c2Available() {
			reason := "父会话已停止"
			if key == db.C2AgentKey && !s.c2Available() {
				reason = "C2 Agent开关已关闭，排队任务未启动"
			}
			_ = s.finishAgentDelegation(job.ID, "cancelled", "", reason, nil)
			s.chatMu.Lock()
			s.clearConversationRunLocked(busyKey)
			s.chatMu.Unlock()
			cancel(agent.AbortChatStoppedByUser)
			return
		}
		if startErr := s.m.pg.StartAgentDelegation(job.ID); startErr != nil {
			log.Printf("[delegation] start #%d persistence failed: %v", job.ID, startErr)
		}
		s.chatMu.Lock()
		delete(s.chatQueued, busyKey)
		s.chatMu.Unlock()
		_, _ = s.m.pg.AppendConvActivity(child.ID, db.Activity{Kind: "progress", Worker: key, Summary: "已取得执行名额，正在启动子 Agent"})
		prompt := delegationInputPrompt(instruction, inputs, outputs, parentDir)
		runErr := s.runConversationTurn(childCtx, cancel, child, prompt, busyKey)
		state, reason := "completed", ""
		if runErr != nil {
			state = "failed"
			reason = runErr.Error()
			if parentStoppedByUser(frame.RunContext) {
				state = "cancelled"
			}
		}
		var summary, result string
		var isError bool
		_ = s.m.pg.QueryRow(`SELECT summary,detail,is_error FROM conversation_activities WHERE conversation_id=$1 AND kind='result' ORDER BY id DESC LIMIT 1`, child.ID).Scan(&summary, &result, &isError)
		if isError && runErr == nil {
			state = "failed"
			if reason = firstLine(strings.TrimSpace(summary), 240); reason == "" {
				reason = "子 Agent 返回错误"
			}
		} else if runErr == nil && strings.HasPrefix(strings.TrimSpace(result), "（达到运行预算上限(") {
			state = "failed"
			if reason = firstLine(strings.TrimSpace(summary), 240); reason == "" {
				reason = "子 Agent 达到运行预算上限且未产出收尾总结"
			}
		}
		if state == "completed" && key == "review_assistant" {
			checkCtx, done := context.WithTimeout(childBase, 5*time.Second)
			if err := s.taskReviewDeliveryCheck(checkCtx, child.ID); err != nil {
				state = "failed"
				reason = err.Error()
			}
			done()
		}
		artifacts := []map[string]any{}
		if state == "completed" {
			// runConversationTurn closes the child turn context on normal exit.
			if key == "js_analyst" {
				s.tryRecoverJSDeliveryFromResult(job, result)
			}
			finalCtx, done := context.WithTimeout(childBase, 15*time.Second)
			if e := s.validateJSAnalysisDelivery(finalCtx, job, true); e != nil {
				state = "failed"
				reason = "JS交付校验失败: " + e.Error()
			}
			done()
			if parentStoppedByUser(frame.RunContext) {
				state = "cancelled"
				reason = "父会话已停止"
			}
		}
		if state == "completed" {
			for _, name := range outputs {
				rel, relErr := delegationLocalPath(parentDir, name)
				if relErr != nil {
					rel, relErr = delegationLocalPath(childDir, name)
				}
				if relErr != nil {
					state = "failed"
					reason = "产物交接失败: " + relErr.Error()
					break
				}
				destination := filepath.Join("delegations", strconv.FormatInt(job.ID, 10), rel)
				size, digest, e := copyDelegationArtifact(childDir, rel, parentDir, destination, "")
				if e != nil {
					state = "failed"
					reason = "产物交接失败: " + e.Error()
					break
				}
				artifacts = append(artifacts, map[string]any{"path": filepath.ToSlash(destination), "size": size, "sha256": digest})
			}
		}
		raw, _ := json.Marshal(artifacts)
		_ = s.finishAgentDelegation(job.ID, state, result, reason, raw)
		s.notifyExecutorAnalysis(job, state)
		_, _ = s.m.pg.AppendConvActivity(c.ID, db.Activity{Kind: "progress", Worker: c.AgentKey, Summary: fmt.Sprintf("委派 #%d · %s · %s", job.ID, target.Name, state), Detail: fmt.Sprintf("执行器: %s\n子会话: #%d\n状态: %s", executor, child.ID, state)})
	}()
	return job, nil
}

type pendingDelegationFinish struct {
	state     string
	result    string
	reason    string
	artifacts json.RawMessage
}

func parentStoppedByUser(ctx context.Context) bool {
	if ctx == nil || ctx.Err() == nil {
		return false
	}
	return !errors.Is(context.Cause(ctx), agent.AbortChatTurnFinished)
}

// finishAgentDelegation persists a delegation's terminal state with bounded
// retries on an independent context; if the database is temporarily down, it
// buffers the exact completion record so background ticks and subsequent reads
// reconcile it once PostgreSQL returns instead of stranding the job in running.
func (s *Server) finishAgentDelegation(id int64, state, result, reason string, artifacts json.RawMessage) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("database unavailable")
	}
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			time.Sleep(time.Duration(attempt) * 150 * time.Millisecond)
		}
		saveCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		lastErr = s.m.pg.FinishAgentDelegationContext(saveCtx, id, state, result, reason, artifacts)
		cancel()
		if lastErr == nil {
			s.delegationFinishMu.Lock()
			delete(s.pendingDelegationFinish, id)
			s.delegationFinishMu.Unlock()
			return nil
		}
	}
	log.Printf("[delegation] finish #%d (%s) persistence failed after retries: %v", id, state, lastErr)
	s.delegationFinishMu.Lock()
	if s.pendingDelegationFinish == nil {
		s.pendingDelegationFinish = make(map[int64]pendingDelegationFinish)
	}
	s.pendingDelegationFinish[id] = pendingDelegationFinish{
		state:     state,
		result:    result,
		reason:    reason,
		artifacts: append(json.RawMessage(nil), artifacts...),
	}
	s.delegationFinishMu.Unlock()
	return lastErr
}

func (s *Server) reconcilePendingDelegationFinishes(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.delegationFinishMu.Lock()
	if len(s.pendingDelegationFinish) == 0 {
		s.delegationFinishMu.Unlock()
		return
	}
	snapshot := make(map[int64]pendingDelegationFinish, len(s.pendingDelegationFinish))
	for id, item := range s.pendingDelegationFinish {
		snapshot[id] = item
	}
	s.delegationFinishMu.Unlock()
	for id, item := range snapshot {
		if ctx != nil && ctx.Err() != nil {
			return
		}
		saveCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		err := s.m.pg.FinishAgentDelegationContext(saveCtx, id, item.state, item.result, item.reason, item.artifacts)
		cancel()
		if err == nil {
			s.delegationFinishMu.Lock()
			delete(s.pendingDelegationFinish, id)
			s.delegationFinishMu.Unlock()
			log.Printf("[delegation] reconciled deferred finish for #%d (%s)", id, item.state)
		}
	}
}

func delegationLocalPath(root, name string) (string, error) {
	if filepath.IsAbs(name) {
		var err error
		name, err = filepath.Rel(root, name)
		if err != nil {
			return "", fmt.Errorf("文件必须在会话工作目录内")
		}
	}
	if !filepath.IsLocal(name) || name == "." {
		return "", fmt.Errorf("文件必须是工作目录内的相对路径")
	}
	return filepath.Clean(name), nil
}
func copyDelegationFile(sourceDir, source, targetDir, target string) (int64, error) {
	size, _, err := copyDelegationArtifact(sourceDir, source, targetDir, target, "")
	return size, err
}

// Hash the exact bytes delivered, and validate any previously recorded receipt
// when forwarding them to an executor. Failed copies leave no usable artifact.
func copyDelegationArtifact(sourceDir, source, targetDir, target, expectedSHA string) (int64, string, error) {
	src, err := os.OpenRoot(sourceDir)
	if err != nil {
		return 0, "", err
	}
	defer src.Close()
	file, err := src.Open(source)
	if err != nil {
		return 0, "", err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 8<<20 {
		return 0, "", fmt.Errorf("仅支持至多 8 MiB 的普通文件")
	}
	dst, err := os.OpenRoot(targetDir)
	if err != nil {
		return 0, "", err
	}
	defer dst.Close()
	if err = dst.MkdirAll(filepath.Dir(target), 0700); err != nil {
		return 0, "", err
	}
	out, err := dst.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
	if err != nil {
		return 0, "", err
	}
	success := false
	defer func() {
		out.Close()
		if !success {
			_ = dst.Remove(target)
		}
	}()
	h := sha256.New()
	size, err := io.Copy(io.MultiWriter(out, h), io.LimitReader(file, (5<<20)+1))
	if err != nil {
		return 0, "", err
	}
	if size > 5<<20 || size != info.Size() {
		return 0, "", errors.New("交付期间文件大小发生变化")
	}
	digest := fmt.Sprintf("%x", h.Sum(nil))
	if expectedSHA != "" && !strings.EqualFold(expectedSHA, digest) {
		return 0, "", errors.New("交付文件 SHA256 与原始回执不一致")
	}
	if err = out.Close(); err != nil {
		return 0, "", err
	}
	success = true
	return size, digest, nil
}

type delegationHook struct {
	s     *Server
	frame *delegationContext
	inner session.HookRunner
}

func (h *delegationHook) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}
func (h *delegationHook) PostToolUse(ctx context.Context, name string, input, result []byte, failed bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, failed)
	}
}
func (h *delegationHook) Stop(ctx context.Context, messages []llm.ChatMessage) (bool, []string, string) {
	if h.inner != nil {
		prevent, blocking, text := h.inner.Stop(ctx, messages)
		if prevent || len(blocking) > 0 {
			return prevent, blocking, text
		}
	}
	if session.InChildSubagent(ctx) || session.InSettlement(ctx) || ctx.Err() != nil {
		return false, nil, ""
	}
	if err := h.s.taskReviewDeliveryCheck(ctx, h.frame.ConversationID); err != nil {
		return false, []string{err.Error()}, ""
	}
	if job, e := h.s.m.pg.DelegationForChild(h.frame.ConversationID); e == nil && job != nil && job.AgentKey == "js_analyst" {
		if err := h.s.validateJSAnalysisDelivery(ctx, job, false); err != nil {
			return false, []string{"JS分析交付尚不符合契约，请修正实际JSON和Markdown后再结束：" + err.Error()}, ""
		}
	}
	h.s.reconcilePendingDelegationFinishes(ctx)
	rows, err := h.s.m.pg.ListAgentDelegations(h.frame.ConversationID, h.frame.RunID)
	if err != nil {
		return false, []string{"无法核对委派状态，请稍后再次查询"}, ""
	}
	for _, row := range rows {
		if row.State == "queued" || row.State == "running" {
			return false, []string{fmt.Sprintf("委派 #%d 尚未完成。请调用 wait_agent_result 等待结果，再核对并汇总；不要只派发就结束。", row.ID)}, ""
		}
		if !row.Delivered {
			return false, []string{fmt.Sprintf("委派 #%d 已结束但结果尚未收取。请调用 get_agent_result，再根据实际状态和产物汇总。", row.ID)}, ""
		}
	}
	if h.frame.Depth == 0 {
		blocking, err := h.s.managedTaskStopCheck(h.frame)
		if err != nil {
			return false, []string{"无法核对正式任务验收状态，请重试查询"}, ""
		}
		if len(blocking) > 0 {
			return false, blocking, ""
		}
	}
	return false, nil, ""
}
func (s *Server) delegationHooks(ctx context.Context, _ string, inner session.HookRunner) session.HookRunner {
	frame, _ := ctx.Value(delegationContextKey{}).(*delegationContext)
	if frame == nil || s.m == nil || s.m.pg == nil {
		return inner
	}
	return &delegationHook{s: s, frame: frame, inner: inner}
}

func (s *Server) listConversationDelegations(w http.ResponseWriter, r *http.Request) {
	_, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	items, err := s.m.pg.ListAgentDelegations(c.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	parent, _ := s.m.pg.DelegationForChild(c.ID)
	canDelegate := false
	if row, e := s.m.pg.GetTool("delegate_agent"); e == nil && row != nil {
		canDelegate = row.Enabled && contains(row.Agents, c.AgentKey)
	}
	tasks := []map[string]any{}
	if rows, err := s.m.pg.AgentTaskRuns(c.ID); err == nil {
		for _, row := range rows {
			if task := s.m.ResolveTask(fmt.Sprint(row.TaskID)); task != nil {
				state := task.lifecycleSnapshot()
				count, _ := s.agentTaskTrafficCount(row.TaskID)
				item := map[string]any{"task_id": fmt.Sprint(row.TaskID), "name": state.Name, "execution_agent": row.ExecutionAgent, "executor_analysis_enabled": row.ExecutorAnalysisEnabled, "status": s.resolvedTaskStatus(task), "queued": state.Queued, "paused": state.Paused, "review_verdict": row.ReviewVerdict, "review_note": row.ReviewNote, "collected": row.Collected, "traffic_count": count}
				if execution, e := s.taskExecutionSnapshot(r.Context(), &row, task); e == nil {
					item["execution"] = execution
				}
				if row.WorkflowEnabled {
					if workflow, e := s.taskWorkflowStatusView(r.Context(), &row, task); e == nil {
						item["workflow"] = workflow
					}
				}
				tasks = append(tasks, item)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"items": items, "tasks": tasks, "executor": c.DelegationExecutor, "task_mode": controllerTaskMode(c), "task_workers": c.TaskWorkers, "parent": parent, "can_delegate": canDelegate, "concurrency": s.currentCoordinationLimits()})
}
func (s *Server) setConversationDelegationExecutor(w http.ResponseWriter, r *http.Request) {
	_, c, ok := s.convByID(w, r)
	if !ok {
		return
	}
	s.chatMu.Lock()
	busy := s.chatBusy[s.convBusyKey(c.ID)]
	s.chatMu.Unlock()
	if busy {
		writeErr(w, 409, "请在本轮结束后更换下游执行器")
		return
	}
	var body struct {
		Executor string `json:"executor"`
	}
	if !decodeConversationRequest(w, r, &body) {
		return
	}
	if body.Executor == "claude_sdk" {
		if err := s.validateClaudeSDKRuntime(); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if err := s.m.pg.SetConversationDelegationExecutor(c.ID, body.Executor); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
