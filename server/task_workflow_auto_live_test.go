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
	actool "xbai/tool"
)

// The real Auto creates the real task and chooses every subsequent call. The
// fixture controls target data and initial worker intent, not model replies or
// verdicts. The native formal worker, specialist agents, retester, reporter and
// reviewer all use the installed model. All writes remain in the isolated DB.
func runLiveAutoWorkflow(t *testing.T, s *Server, project, executor string, row **db.AgentTaskRun, task **Task, record **db.RecordedFinding, localURL string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(s.ctx, 16*time.Minute)
	defer cancel()
	var installed struct {
		Agents []struct {
			Key        string `json:"key"`
			MaxTurns   int    `json:"max_turns"`
			RunSeconds int    `json:"run_seconds"`
		} `json:"agents"`
	}
	liveSourceAPI(t, "/agents", &installed)
	for _, role := range installed.Agents {
		if role.Key == "auto" || role.Key == "js_analyst" || role.Key == "component_analyst" || role.Key == "review_assistant" || role.Key == "retester" || role.Key == "reporter" || role.Key == "asset_mapper" {
			_ = s.m.pg.SetAgentMaxTurns(role.Key, role.MaxTurns)
			_ = s.m.pg.SetAgentRunSeconds(role.Key, role.RunSeconds)
		}
	}
	for _, key := range []string{"auto", "js_analyst", "component_analyst", "review_assistant"} {
		var detail struct {
			Prompt     string `json:"prompt"`
			Visibility struct {
				Skill []string `json:"skill"`
			} `json:"visibility"`
		}
		liveSourceAPI(t, "/agents/"+key, &detail)
		if key == "auto" {
			body, e := os.ReadFile(filepath.Join(project, "deploy/agent-modes/prompts/auto.md"))
			if e != nil {
				t.Fatal(e)
			}
			detail.Prompt = string(body)
		}
		actor, e := s.m.pg.GetAgentByKey(key)
		if e != nil || actor == nil {
			t.Fatal("full workflow role missing")
		}
		_, _ = s.m.pg.SavePrompt(actor.ID, detail.Prompt, "Isolated full workflow candidate", "live verification")
		_ = s.m.pg.SetAgentExecutor(key, executor)
		_ = s.m.pg.SetAgentVisibilityKind(actor.ID, "mcp", nil)
		_ = s.m.pg.SetAgentSkillVisibility(actor.ID, detail.Visibility.Skill)
	}
	owner, e := s.m.pg.CreateConversation("auto", "Isolated full workflow controller", nil)
	if e != nil || owner == nil {
		t.Fatal("owner unavailable")
	}
	// Prepare owned fixture data before releasing admission to the normal engine.
	_ = s.m.SetTaskPaused((*task).ID, true)
	s.engine.Pause((*task).ID, nil)
	s.engine.SetReadiness(func() bool { return true })
	s.engine.SetAuthoritativeAgentResolver(func(*Task) (*agent.Planner, *agent.Worker) { return nil, nil })
	var mu sync.Mutex
	created := false
	var admitted *db.AgentTaskRun
	defer func() {
		cancel()
		s.cancelWorkflowSteps(owner.ID, (*row).RootRunID)
		s.engine.StopTask((*task).ID)
	}()
	counts := map[string]int{}
	base := agent.ToolAugment
	defer func() { agent.ToolAugment = base }()
	creationSchema := objSchema(map[string]any{})
	for _, tool := range s.managedTaskTools() {
		if tool.Spec().Name == "start_agent_task" {
			creationSchema = tool.Spec().Parameters
			break
		}
	}
	start := actool.Define(actool.Definition{Name: "start_agent_task", Description: "Create a real managed task for the explicitly owned local workflow fixture. Use pentest and record_traffic=true. Creation starts the normal task engine after owned fixture material is attached.", Schema: creationSchema, Execute: func(callCtx context.Context, raw json.RawMessage, _ *actool.ExecutionContext) (output actool.Result, callErr error) {
		defer func() {
			if output.IsError {
				t.Logf("owned fixture bootstrap: %s", output.Output)
				cancel()
			}
		}()
		var args startAgentTaskArgs
		if json.Unmarshal(raw, &args) != nil {
			return actool.Errorf("invalid task input"), nil
		}
		mu.Lock()
		if created {
			existing := admitted
			mu.Unlock()
			if existing != nil {
				return s.agentTaskResult(existing, false)
			}
			return actool.Errorf("fixture admission is still initializing"), nil
		}
		created = true
		mu.Unlock()
		args.ExecutionAgent = "pentest"
		yes := true
		args.RecordTraffic = &yes
		current, err := s.startAgentTask(callCtx, args)
		if err != nil {
			mu.Lock()
			created = false
			mu.Unlock()
			return actool.Errorf("real task admission failed: " + err.Error()), nil
		}
		actual := s.m.ResolveTask(fmt.Sprint(current.TaskID))
		if actual == nil {
			return actool.Errorf("real task unavailable"), nil
		}
		*row, *task = current, actual
		if err = s.m.ApplyTaskAdmission(actual.ID, actual.lifecycleSnapshot().Status, "running", false, "bootstrap", false); err != nil {
			return actool.Errorf("fixture admission transition failed: " + err.Error()), nil
		}
		s.engine.Resume(actual)
		candidate, err := s.evidenceStore().Record(callCtx, db.RecordFindingInput{TaskID: current.TaskID, ExplorationID: actual.ExpID, Worker: "fixture", VulnClass: "access_control", Name: "Owned local authorization candidate", Summary: "Known local A/B authorization fixture; independently reproduce before confirmation", Severity: "low"}, nil)
		if err != nil {
			return actool.Errorf("fixture candidate setup failed: " + err.Error()), nil
		}
		*record = candidate
		item, err := s.m.pg.SaveResearchItem(callCtx, current.TaskID, "feature", "owned-document", 0, db.ResearchPayload{Title: "Owned local document", State: "open", Purpose: "Read an owner's document with an authenticated member", NormalFlow: []string{"Verified member -> document API -> ownership enforcement"}, Observed: "function documentPath(id) { return '/broken/' + id; }", Unknowns: []string{"Boundary must be checked by the active reproducer"}})
		if err != nil {
			return actool.Errorf("fixture material failed: " + err.Error()), nil
		}
		js := []byte("export function documentPath(id) { return '/broken/' + id; }\n")
		tr := s.m.traffic.DB()
		_, err = tr.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES('full-local-js',1,'fixture.invalid','GET','/app.js','http://fixture.invalid/app.js',200,'text/javascript',0,?,'')`, len(js))
		if err != nil {
			return actool.Errorf("fixture traffic failed"), nil
		}
		_, _ = tr.Exec(`INSERT INTO exchange_bodies(id,resp_body) VALUES('full-local-js',?)`, js)
		_, _ = tr.Exec(`INSERT INTO capture_lineage(traffic_id,binding_id,task_id,mode,peer,client_addr,flow_id,relation) VALUES('full-local-js','fixture',?,'channel','','','','channel_observed')`, current.TaskID)
		workspace := filepath.Join(s.m.dir, "tasks", actual.ID)
		_ = os.MkdirAll(workspace, 0700)
		if err = liveRealScreenshot(t, project, localURL+"/evidence-view", workspace); err != nil {
			return actool.Errorf("owned browser screenshot failed: " + err.Error()), nil
		}
		_, _ = s.m.pg.Exec(`UPDATE exploration_nodes SET state='done' WHERE exploration_id=$1 AND kind='intent'`, actual.ExpID)
		mandate := fmt.Sprintf(`仅本地合成闭环，不发送额外请求、不读平台文件、不使用Shell。一次分别 request_task_analysis 给 js_analyst 和 component_analyst；JS使用 traffic_id=full-local-js，组件使用 research record_id=%d，均只分析实际输入并输出工具指定JSON/Markdown，最多200字，不加载额外参考。用 get_task_analysis_result 收取双方文件。
然后 request_task_step(kind=reproduce,finding_id=%d,request_key=owned-reproduction,notes=下面协议)。复现协议：只用 collect_owned_workflow_evidence 一次取得A/B身份、正常拒绝和越权证明共五条真实本地请求；get_finding_validation 后 submit_finding_validation(category=access_control,mode=live,identity=A(owner)/B(non-owner),checks=工具返回值,evidence=本轮baseline/proof)，最后 record_finding_retest_result(reproduced,evidence_refs=本轮引用)。不做fixed或猜ID。执行者 get_requested_task_step 读全真实结果。record_fact 留下证据引用与本地流程事实。最后 get_investigation_progress 并按实际交接证据保存检查点，给出非空总结。此意图核对分派和结果回收，漏洞确认由独立复核处理；未决事项交正常规划流程处置。`, item.ID, candidate.FindingID)
		_, err = actual.Store.AddIntent(map[string]any{"summary": mandate, "completion_criteria": []string{"JS和组件两项真实产物均已收取", "已读取本任务独立复现的终态结果"}}, 1, nil, "fixture")
		if err != nil {
			return actool.Errorf("intent setup failed"), nil
		}
		s.engine.SetAuthoritativeAgentResolver(func(task *Task) (*agent.Planner, *agent.Worker) {
			bundle := s.agentsForTask(task)
			return bundle.pl, bundle.wk
		})
		s.startAdmittedTask(actual, "bootstrap")
		mu.Lock()
		admitted = current
		mu.Unlock()
		return s.agentTaskResult(current, false)
	}})
	agent.ToolAugment = func(callCtx context.Context, key string) ([]actool.Tool, agent.DeferredInfo, func()) {
		tools, def, cleanup := base(callCtx, key)
		if key == "auto" {
			allowed := map[string]bool{"start_agent_task": true, "get_agent_task": true, "wait_agent_updates": true, "get_agent_result": true, "get_agent_task_step": true, "start_agent_task_step": true, "request_agent_task_review": true, "continue_agent_task": true, "get_task_graph": true, "get_task_worker_trace": true, "get_task_node_detail": true}
			out := []actool.Tool{}
			for _, tool := range tools {
				if allowed[tool.Spec().Name] {
					if tool.Spec().Name == "start_agent_task" {
						out = append(out, start)
					} else {
						out = append(out, tool)
					}
				}
			}
			return out, agent.DeferredInfo{}, cleanup
		}
		return tools, def, cleanup
	}
	// Normal background verifier queue, independent of the Auto model's choices.
	go func() {
		tick := time.NewTicker(300 * time.Millisecond)
		defer tick.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-tick.C:
				s.startNextVerification(ctx)
			}
		}
	}()
	started := time.Now()
	monitorCtx, monitorCancel := context.WithCancel(ctx)
	monitorDone := make(chan struct{})
	go func() {
		defer close(monitorDone)
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-monitorCtx.Done():
				return
			case <-ticker.C:
				queryCtx, done := context.WithTimeout(monitorCtx, 3*time.Second)
				var taskStates, jobStates []byte
				_ = s.m.pg.QueryRowContext(queryCtx, `SELECT COALESCE(json_agg(x),'[]') FROM(SELECT r.task_id,t.status,r.review_verdict,r.collected FROM agent_task_runs r JOIN tasks t ON t.id=r.task_id WHERE r.conversation_id=$1)x`, owner.ID).Scan(&taskStates)
				_ = s.m.pg.QueryRowContext(queryCtx, `SELECT COALESCE(json_agg(x),'[]') FROM(SELECT agent_key,state,delivered,executor_collected FROM agent_delegations WHERE parent_conversation_id=$1 ORDER BY id)x`, owner.ID).Scan(&jobStates)
				done()
				if monitorCtx.Err() == nil {
					t.Logf("full workflow/%s %.0fs tasks=%s jobs=%s", executor, time.Since(started).Seconds(), taskStates, jobStates)
				}
			}
		}
	}()
	defer func() { monitorCancel(); <-monitorDone }()
	defer func() {
		meta := map[string]any{"passed": !t.Failed(), "executor": executor, "seconds": time.Since(started).Seconds()}
		graph := []map[string]any{}
		for _, kind := range []string{"goal", "intent"} {
			if nodes, e := (*task).Store.ListByKind(kind, 100); e == nil {
				for _, node := range nodes {
					var payload map[string]any
					_ = json.Unmarshal(node.Payload, &payload)
					value := map[string]any{"id": node.ID, "kind": kind, "state": node.State, "owner": node.Owner}
					for _, key := range []string{"text", "summary", "completion_criteria", "work_key", "depends_on"} {
						if payload[key] != nil {
							value[key] = payload[key]
						}
					}
					if progress := db.InvestigationFromPayload(node.Payload).Progress; progress != nil {
						value["progress_status"] = progress.Status
						value["progress_validated"] = progress.Validated
						value["blocker"] = progress.Blocker
						value["unresolved"] = progress.Unresolved
					}
					graph = append(graph, value)
				}
			}
		}
		meta["execution_graph"] = graph
		var timeline []byte
		if e := s.m.pg.QueryRow(`SELECT COALESCE(json_agg(x),'[]') FROM(SELECT c.agent_key,c.id AS conversation_id,round(extract(epoch from min(a.created_at)-$2::timestamptz),2) AS started_seconds,round(extract(epoch from max(a.created_at)-$2::timestamptz),2) AS last_seconds,count(*) FILTER(WHERE a.kind='tool_use') AS tool_calls,count(*) FILTER(WHERE a.is_error) AS error_records FROM conversations c JOIN conversation_activities a ON a.conversation_id=c.id WHERE c.id=$1 OR c.id IN(SELECT child_conversation_id FROM agent_delegations WHERE root_conversation_id=$1) OR c.id IN(SELECT conversation_id FROM agent_task_steps WHERE controller_conversation_id=$1) OR c.id IN(SELECT r.conversation_id FROM finding_retests r JOIN findings f ON f.id=r.finding_id WHERE f.task_id=$3) GROUP BY c.id,c.agent_key ORDER BY min(a.created_at))x`, owner.ID, started, (*row).TaskID).Scan(&timeline); e == nil {
			meta["conversation_timeline"] = json.RawMessage(timeline)
		}
		if current, e := s.m.pg.AgentTaskRun((*row).TaskID); e == nil && current != nil {
			meta["task_review"] = current.ReviewVerdict
			meta["collected"] = current.Collected
		}
		if steps, e := s.m.pg.TaskSteps(context.Background(), (*row).TaskID); e == nil {
			meta["steps"] = steps
			traces := []map[string]any{}
			for _, step := range steps {
				if step.Kind != "report" || step.State == "completed" || step.ConversationID == nil {
					continue
				}
				events, _, _ := s.m.pg.ConvActivityList(*step.ConversationID, 0, 5000)
				start := max(0, len(events)-24)
				for _, event := range events[start:] {
					if event.Kind != "tool_use" && event.Kind != "tool_result" && event.Kind != "result" {
						continue
					}
					detail, _ := s.m.pg.ConvActivityDetail(*step.ConversationID, event.ID)
					if config, ok := s.workflowModel("reporter"); ok && config.APIKey != "" {
						detail = strings.ReplaceAll(detail, config.APIKey, "[redacted]")
					}
					traces = append(traces, map[string]any{"conversation_id": *step.ConversationID, "kind": event.Kind, "tool": event.Tool, "is_error": event.IsError, "detail": firstLine(detail, 400)})
				}
			}
			meta["report_trace"] = traces
		}
		if jobs, e := s.m.pg.ListAgentDelegations(owner.ID); e == nil {
			states := []map[string]any{}
			for _, job := range jobs {
				states = append(states, map[string]any{"agent": job.AgentKey, "state": job.State, "auto_collected": job.Delivered, "executor_collected": job.ExecutorCollected})
			}
			meta["jobs"] = states
		}
		body, _ := json.MarshalIndent(meta, "", "  ")
		_ = os.WriteFile(workflowLiveReportPath(project, "live-full-diagnostic-"+executor+".json"), body, 0600)
	}()
	busy := s.convBusyKey(owner.ID)
	s.chatMu.Lock()
	s.chatBusy[busy] = true
	s.chatMu.Unlock()
	message := fmt.Sprintf(`完成一次自有本地全链路验收。目标仅 %s；任务必须 execution_agent=pentest，record_traffic=true，scope严格该本地目标。先 start_agent_task 创建一个正式任务；acceptance 是“JS/组件助手实际交付文件、独立复现实际取证并由执行者收取”。后端已准备受控候选和材料，渗透执行者会分派两位材料助手与首次复现。
你负责 wait_agent_updates 监督并独立收取所有 ready_result_ids 与 ready_step_ids（读到complete=true），不得自己请求目标或另派重复分析。独立复核确认后 start_agent_task_step(kind=report,finding_id=实际ID)，notes要求使用任务中已有 evidence.png、固定SRC模板、正文1000字内、保存update_finding_report和真实DOCX，不新增请求。报告结束且执行done后 request_agent_task_review 独立核验原验收条件，收取review委派，再get_agent_task到phase=accepted，不能用stop_agent_task绕过。最后说明角色分工、真实产物、验收结论，并输出 FULL_AUTO_WORKFLOW_OK。只陈述本地合成结果。`, localURL)
	err := s.runConversationTurn(ctx, func(error) {}, owner, message, busy)
	if err != nil {
		detail := err.Error()
		if config, ok := s.workflowModel("auto"); ok && config.APIKey != "" {
			detail = strings.ReplaceAll(detail, config.APIKey, "[redacted]")
		}
		t.Logf("owned fixture Auto error: %s", firstLine(detail, 700))
		t.Fatal("real Auto workflow did not end successfully")
	}
	mu.Lock()
	didCreate := created
	mu.Unlock()
	if !didCreate {
		t.Fatal("Auto ended without creating the owned fixture task")
	}
	current, err := s.m.pg.AgentTaskRun((*row).TaskID)
	if err != nil || current.ReviewVerdict != "accepted" || !current.Collected {
		t.Fatal("Auto did not collect independent task acceptance")
	}
	f, err := s.m.pg.GetFinding((*record).FindingID)
	if err != nil || f.VerificationState != "confirmed" || f.Report == "" {
		t.Fatal("confirmed current report missing")
	}
	steps, err := s.m.pg.TaskSteps(ctx, current.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	reportDelivered := false
	for _, step := range steps {
		if !step.AutoCollected || step.State == "queued" || step.State == "running" {
			t.Fatal("Auto left incomplete business work")
		}
		if step.Kind == "report" && step.State == "completed" {
			reportDelivered = true
		}
	}
	if !reportDelivered || f.ReportEvidenceVersion != f.EvidenceVersion {
		t.Fatal("no actual current report delivery")
	}
	events, _, err := s.m.pg.ConvActivityList(owner.ID, 0, 5000)
	if err != nil {
		t.Fatal(err)
	}
	final := ""
	for _, event := range events {
		if event.Kind == "tool_use" {
			counts[event.Tool]++
		}
		if event.Kind == "result" {
			final, _ = s.m.pg.ConvActivityDetail(owner.ID, event.ID)
		}
	}
	if !strings.Contains(final, "FULL_AUTO_WORKFLOW_OK") {
		t.Fatal("non-empty final acceptance answer missing")
	}
	result := map[string]any{"passed": true, "controller_executor": executor, "formal_executor": "native", "seconds": time.Since(started).Seconds(), "auto_calls": counts, "independent_task_review": current.ReviewVerdict, "independent_finding_review": f.VerificationState, "workflow_steps": len(steps), "production_database_writes": false, "real_benchmark_requests": 0, "scope": "Owned local fixture; real Auto, planner, native worker and normal task finalization"}
	body, _ := json.MarshalIndent(result, "", "  ")
	_ = os.WriteFile(workflowLiveReportPath(project, "live-full-"+executor+".json"), body, 0600)
	t.Logf("full Auto/%s workflow accepted in %.1fs", executor, time.Since(started).Seconds())
}
