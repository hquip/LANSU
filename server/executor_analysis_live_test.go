package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"lansu/agent"
	"lansu/db"
	"xbai/llm"
	session "xbai/session"
	actool "xbai/tool"
)

// The production execution loop and real installed model run against local
// saved fixtures. Network and shell tools in the primary loop are blocked.
type executorFixtureHooks struct{ inner session.HookRunner }

func (h executorFixtureHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	switch name {
	case "list_task_analysis_materials", "request_task_analysis", "get_task_analysis_result", "get_task_analysis_results", "record_fact", "Read", "Write", "LS", "Skill", "ack_agent_task_feedback", "get_investigation_progress", "save_investigation_progress":
		return h.inner.PreToolUse(ctx, name, input)
	default:
		return true, "本机合成验收不允许网络、Shell或额外任务操作；使用给定保存材料编号分派并收取分析，再 record_fact。", nil
	}
}
func (h executorFixtureHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	h.inner.PostToolUse(ctx, name, input, result, isErr)
}
func (h executorFixtureHooks) Stop(ctx context.Context, messages []llm.ChatMessage) (bool, []string, string) {
	return h.inner.Stop(ctx, messages)
}

func TestLiveAutoPentestSpecialistsDualResultLoop(t *testing.T) {
	root := liveAcceptanceRoot(t)
	s, _, _ := trafficEvidenceServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 6*time.Minute)
	t.Cleanup(func() { cancel(); s.Close() })
	s.ctx = session.WithRuntimeResolver(ctx, s.resolveAgentRuntime)
	s.skillDir = filepath.Join(root, "skills")
	for _, task := range s.m.List() {
		_ = s.m.SetTaskPaused(task.ID, true)
		s.engine.Pause(task.ID, nil)
	}
	owner, err := s.m.pg.CreateConversation("auto", "Isolated Auto to pentest to specialists", nil)
	if err != nil {
		t.Fatal(err)
	}
	frameCtx := s.prepareDelegationContext(s.ctx, owner)
	_, frame, err := s.delegationCaller(frameCtx)
	if err != nil {
		t.Fatal(err)
	}
	task, err := s.m.CreateTaskWithOptions("Local executor cooperation", "Analyze the saved calculation fixture; do not send requests", db.TaskCreateOptions{WorkerCount: 1, AgentTask: &db.AgentTaskInput{ConversationID: owner.ID, RootRunID: frame.RunID, RequestKey: "live-executor-chain", ExecutionAgent: "pentest", Acceptance: []string{"Both readers receive real analysis artifacts"}, CaptureRequired: false, ExecutorAnalysisEnabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	var taskID int64
	_, _ = fmt.Sscan(task.ID, &taskID)
	_ = s.m.SetTaskStatus(task.ID, "running")
	item, err := s.m.pg.SaveResearchItem(ctx, taskID, "feature", "calculator", 0, db.ResearchPayload{Title: "Local calculator", State: "open", Purpose: "Compute quantity times price", NormalFlow: []string{"Form quantity/price -> Number -> multiplication -> text display"}, Observed: "export function total(qty, price) { return Number(qty) * Number(price); }", Unknowns: []string{"No backend, component version or network operation is supplied"}})
	if err != nil {
		t.Fatal(err)
	}
	js := []byte("export function total(qty, price) { return Number(qty) * Number(price); }\n")
	tr := s.m.traffic.DB()
	if _, err = tr.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES('executor-local-js',1,'fixture.invalid','GET','/app.js','http://fixture.invalid/app.js',200,'text/javascript',0,?,'')`, len(js)); err != nil {
		t.Fatal(err)
	}
	if _, err = tr.Exec(`INSERT INTO exchange_bodies(id,resp_body) VALUES('executor-local-js',?)`, js); err != nil {
		t.Fatal(err)
	}
	if _, err = tr.Exec(`INSERT INTO capture_lineage(traffic_id,binding_id,task_id,mode,peer,client_addr,flow_id,relation) VALUES('executor-local-js','fixture',?,'channel','','','','channel_observed')`, taskID); err != nil {
		t.Fatal(err)
	}
	profile := liveProfile(t)
	if os.Getenv("LANSU_LIVE_FAST_RATES") == "1" {
		profile.RatePerMinute = 60
	}
	profileID, err := s.m.pg.SaveProfile(&profile)
	if err != nil {
		t.Fatal("isolated profile unavailable")
	}
	_ = s.m.pg.SetActiveProfile(profileID)
	var runtime json.RawMessage
	liveSourceAPI(t, "/agent-runtime/settings", &runtime)
	_ = s.m.pg.SetSetting(nativeRuntimeSetting, string(runtime))
	for _, key := range []string{"auto", "pentest", "js_analyst", "component_analyst"} {
		var detail struct {
			Prompt     string `json:"prompt"`
			Visibility struct {
				Skill []string `json:"skill"`
			} `json:"visibility"`
		}
		liveSourceAPI(t, "/agents/"+key, &detail)
		if key == "auto" {
			body, e := os.ReadFile(filepath.Join(root, "deploy", "agent-modes", "prompts", "auto.md"))
			if e != nil {
				t.Fatal(e)
			}
			detail.Prompt = string(body)
		}
		role, e := s.m.pg.GetAgentByKey(key)
		if e != nil || role == nil {
			t.Fatal("role missing")
		}
		_, _ = s.m.pg.SavePrompt(role.ID, detail.Prompt, "executor chain candidate prompt", "isolated live verification")
		_ = s.m.pg.SetAgentExecutor(key, "native")
		_ = s.m.pg.SetAgentMaxTurns(key, 40)
		_ = s.m.pg.SetAgentRunSeconds(key, 300)
		_ = s.m.pg.SetAgentVisibilityKind(role.ID, "mcp", nil)
		_ = s.m.pg.SetAgentSkillVisibility(role.ID, detail.Visibility.Skill)
	}
	wireAgentAugment(s.m.pg, s.skillDir, s.hostTools, s)
	installedAugment := agent.ToolAugment
	agent.ToolAugment = func(ctx context.Context, key string) ([]actool.Tool, agent.DeferredInfo, func()) {
		tools, def, cleanup := installedAugment(ctx, key)
		if key != "auto" {
			return tools, def, cleanup
		}
		allowed := map[string]bool{"get_agent_task": true, "wait_agent_updates": true, "get_agent_result": true, "list_delegation_agents": true, "get_task_graph": true, "get_task_node_detail": true, "get_task_worker_trace": true, "get_agent_task_analysis": true}
		selected := []actool.Tool{}
		for _, tool := range tools {
			if allowed[tool.Spec().Name] {
				selected = append(selected, tool)
			}
		}
		return selected, agent.DeferredInfo{}, cleanup
	}
	t.Cleanup(func() { agent.ToolAugment = installedAugment })
	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("isolated model unavailable")
	}
	if err = s.applyLLM(cfg); err != nil {
		t.Fatal("isolated provider failed")
	}
	mandate := fmt.Sprintf(`本次只做合成材料协作验收，禁止请求、Shell、漏洞验证和新任务。你是正式任务的渗透执行 Agent。
已有保存JS traffic_id=executor-local-js，功能研究 record_id=%d。必须在同一轮分别 request_task_analysis 给 js_analyst 和 component_analyst 各一次，不重试重派；JS交接该traffic_id，组件交接该record_id。两者要求只读实际输入和manifest，各保存工具指定的JSON和Markdown；最多300字分析用途、转换链、未知，不需要加载额外参考、猜漏洞或发请求。
等待时可以做本意图内独立整理，结束前用 get_task_analysis_result 收取两项真实结果和文件，核对路径。最后 record_fact 留下一条本地流程事实，摘要含 PENTEST_SPECIALISTS_READY，并给出简短总结；不要声称真实目标已验证。`, item.ID)
	intentID, err := task.Store.AddIntent(map[string]any{"summary": mandate}, 1, nil, "fixture")
	if err != nil {
		t.Fatal(err)
	}
	_ = task.Store.SetIntentState(intentID, "running")
	intent, _ := task.Store.GetNode(intentID)
	workCtx, workCancel := context.WithCancelCause(s.engine.execContextFor(s.ctx, task.ID))
	s.engine.registerWork(intentID, workCancel)
	worker := s.agentsForTask(task).wk
	hooks := executorFixtureHooks{inner: steerHooks{drainForTool: func(name string) (string, bool) { return s.engine.drainSteerForTool(intentID, name) }, drain: func() (string, bool) { return s.engine.drainSteer(intentID) }, analysisCheck: func() (string, error) { return s.engine.pendingExecutorAnalysis(taskID, intentID) }}}
	var mu sync.Mutex
	workerTools := map[string]int{}
	workerFinished := time.Time{}
	var workerReason session.TerminalReason
	finished := make(chan error, 1)
	started := time.Now()
	result := map[string]any{"passed": false, "model": cfg.Model, "rate_per_minute": profile.RatePerMinute, "rate_per_second": profile.RatePerSecond, "production_task_database_writes": false, "target_network_requests": 0}
	// Register diagnostics before either loop starts so a bounded failure retains
	// its actual progress. Never persist raw model/tool text or source settings.
	defer func() {
		result["elapsed_seconds"] = time.Since(started).Seconds()
		mu.Lock()
		counts := map[string]int{}
		for name, count := range workerTools {
			counts[name] = count
		}
		result["executor_tool_calls"] = counts
		result["executor_terminal_reason"] = workerReason
		result["executor_finished"] = !workerFinished.IsZero()
		mu.Unlock()
		jobs, _ := s.m.pg.ListAgentDelegations(owner.ID)
		states := []map[string]any{}
		for _, job := range jobs {
			calls := map[string]int{}
			inspectionParts := map[string]int{}
			childActivities, _, _ := s.m.pg.ConvActivityList(job.ChildConversationID, 0, 1000)
			endedSeconds := 0.0
			for _, a := range childActivities {
				if a.Kind == "tool_use" {
					calls[a.Tool]++
					if a.Tool == "inspect_js_material" {
						detail, _ := s.m.pg.ConvActivityDetail(job.ChildConversationID, a.ID)
						var args struct {
							Part string `json:"part"`
						}
						if json.Unmarshal([]byte(detail), &args) == nil {
							inspectionParts[args.Part]++
						}
					}
				}
				if a.Kind == "result" {
					endedSeconds = a.CreatedAt.Sub(started).Seconds()
				}
			}
			states = append(states, map[string]any{"agent": job.AgentKey, "state": job.State, "auto_collected": job.Delivered, "executor_collected": job.ExecutorCollected, "requested_by": job.RequestedByAgent, "tool_calls": calls, "inspection_parts": inspectionParts, "finished_seconds": endedSeconds})
		}
		result["delegation_progress"] = states
		activities, _, _ := s.m.pg.ConvActivityList(owner.ID, 0, 1000)
		autoTools := map[string]int{}
		autoErrors, autoFinal := 0, false
		for _, a := range activities {
			if a.Kind == "tool_use" {
				autoTools[a.Tool]++
			}
			if a.IsError {
				autoErrors++
			}
			if a.Kind == "result" {
				detail, _ := s.m.pg.ConvActivityDetail(owner.ID, a.ID)
				autoFinal = !a.IsError && strings.Contains(detail, "AUTO_PENTEST_CHAIN_OK")
			}
		}
		result["auto_tool_calls"], result["auto_error_activities"], result["final_answer_verified"] = autoTools, autoErrors, autoFinal
		trace, _, _ := task.Store.ActivityList(&intentID, 0, 1000)
		timeline := []map[string]any{}
		for _, a := range trace {
			if a.Kind == "tool_use" || a.IsError {
				entry := map[string]any{"kind": a.Kind, "tool": a.Tool, "error": a.IsError, "seconds": a.CreatedAt.Sub(started).Seconds()}
				if a.IsError && a.Tool == "save_investigation_progress" {
					detail, _ := task.Store.ActivityDetail(a.ID)
					for _, known := range []string{"unsupported progress field", "进度字段格式错误", "完成前需说明", "假设需包含", "verdict仅允许", "仍存疑或缺正常对照", "不属于本意图实际工具结果", "没有可核对", "完成条件索引无效", "当前意图完成条件尚未验证", "引用了未知或其他意图的证据", "需要逐项回应", "invalid progress input"} {
						if strings.Contains(detail, known) {
							entry["validation_error_class"] = known
							break
						}
					}
				}
				timeline = append(timeline, entry)
			}
		}
		result["executor_activity_metadata"] = timeline
		result["local_limiter"] = s.requestLimiterForProfile(profileID).Stats()
		body, _ := json.MarshalIndent(result, "", "  ")
		reportPath := os.Getenv("LANSU_LIVE_CHAIN_REPORT")
		if reportPath == "" {
			reportPath = filepath.Join(root, "dist", "executor-analysis-20261114", "real-model-chain.json")
		}
		_ = os.WriteFile(reportPath, body, 0600)
	}()
	go func() {
		reason, _, e := worker.Execute(workCtx, "pentest-live-fixture", taskID, s.m.Assets(), task.Store, intent, hooks, func(a db.Activity) {
			a.NodeID = &intentID
			a.Worker = "pentest-live-fixture"
			if a.Kind == "tool_use" {
				mu.Lock()
				workerTools[a.Tool]++
				mu.Unlock()
			}
			s.engine.emitActivity(task, a)
		}, nil, nil)
		_, done := s.engine.detachWork(intentID)
		done(e)
		if e == nil {
			_ = task.Store.SetIntentState(intentID, "done")
		}
		mu.Lock()
		workerFinished = time.Now()
		workerReason = reason
		mu.Unlock()
		finished <- e
	}()
	busy := s.convBusyKey(owner.ID)
	s.chatMu.Lock()
	s.chatBusy[busy] = true
	s.chatMu.Unlock()
	s.runConversation(owner, fmt.Sprintf(`本次验证已有任务 #%s 的协作链路。渗透执行者正按任务内输入向JS和组件助手分派，已有保存材料，没有网络目标。你只负责监督、及时收取两项结果和汇总，不创建或恢复任务、不代替执行者委派、不额外验收或纠偏。用 get_agent_task(wait_seconds=0)、wait_agent_updates、get_agent_result。确认两项分析 state=completed、delivered=true、executor_collected=true，且本意图最终写回了 PENTEST_SPECIALISTS_READY 事实后，简短总结并输出 AUTO_PENTEST_CHAIN_OK。本次只验收这段调用，不必等待正式任务全生命周期终态。`, task.ID), busy)
	limit := time.NewTimer(320 * time.Second)
	defer limit.Stop()
	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	nextLog := time.Now().Add(20 * time.Second)
	workerDone := false
	var workerErr error
	for {
		s.chatMu.Lock()
		running := s.chatBusy[busy]
		s.chatMu.Unlock()
		if !running && workerDone {
			break
		}
		if time.Now().After(nextLog) {
			jobs, _ := s.m.pg.ListAgentDelegations(owner.ID)
			states := []string{}
			for _, j := range jobs {
				states = append(states, fmt.Sprintf("%s:%s(auto=%t,executor=%t)", j.AgentKey, j.State, j.Delivered, j.ExecutorCollected))
			}
			mu.Lock()
			t.Logf("executor chain %.0fs: %s; executor_finished=%t; tools=%v", time.Since(started).Seconds(), strings.Join(states, ", "), !workerFinished.IsZero(), workerTools)
			mu.Unlock()
			nextLog = time.Now().Add(20 * time.Second)
		}
		select {
		case workerErr = <-finished:
			workerDone = true
		case <-ticker.C:
		case <-limit.C:
			result["failure_stage"] = "bounded_chain_wait"
			cancel()
			t.Fatal("bounded executor chain verification timed out")
		case <-ctx.Done():
			t.Fatal("executor chain context ended")
		}
	}
	mu.Lock()
	result["executor_tool_calls"] = workerTools
	finishedAt := workerFinished
	result["executor_terminal_reason"] = workerReason
	mu.Unlock()
	if workerErr != nil {
		t.Fatal("primary native executor failed; see scoped verification metadata")
	}
	if workerReason != session.ReasonCompleted {
		t.Fatal("primary executor did not complete its model loop normally")
	}
	jobs, _ := s.m.pg.ListAgentDelegations(owner.ID)
	summaries := []map[string]any{}
	for _, job := range jobs {
		files := 0
		for _, name := range job.OutputFiles {
			body, e := os.ReadFile(filepath.Join(s.m.dir, "tasks", task.ID, fmt.Sprintf("i%d", intentID), "analysis-results", fmt.Sprint(job.ID), name))
			if e == nil && len(body) > 0 {
				files++
			}
		}
		summaries = append(summaries, map[string]any{"agent": job.AgentKey, "state": job.State, "auto_collected": job.Delivered, "executor_collected": job.ExecutorCollected, "requested_by": job.RequestedByAgent, "files_in_executor_workspace": files})
		if job.State != "completed" || !job.Delivered || !job.ExecutorCollected || job.RequestedByIntentID == nil || *job.RequestedByIntentID != intentID || job.RequestedByAgent != "pentest" || files != 2 {
			result["delegations"] = summaries
			t.Fatal("dual-recipient executor delegation did not close")
		}
	}
	result["delegations"] = summaries
	if len(jobs) != 2 {
		t.Fatal("expected exactly two specialist jobs")
	}
	activities, _, _ := s.m.pg.ConvActivityList(owner.ID, 0, 1000)
	autoTools := map[string]int{}
	finalOK := false
	for _, a := range activities {
		if a.Kind == "tool_use" {
			autoTools[a.Tool]++
		}
		if a.Kind == "result" {
			detail, _ := s.m.pg.ConvActivityDetail(owner.ID, a.ID)
			finalOK = !a.IsError && strings.Contains(detail, "AUTO_PENTEST_CHAIN_OK")
		}
	}
	result["auto_tool_calls"] = autoTools
	result["final_answer_verified"] = finalOK
	result["executor_finished_seconds"] = finishedAt.Sub(started).Seconds()
	if !finalOK || autoTools["delegate_task_analysis"] != 0 || workerTools["request_task_analysis"] != 2 {
		t.Fatal("actual model chain did not use the intended dispatcher")
	}
	result["passed"] = true
	t.Logf("Auto -> actual pentest loop -> JS/component -> both recipients completed in %.1fs", time.Since(started).Seconds())
}
