package server

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"lansu/db"
	session "xbai/session"
)

// Actual installed model and native agent loops, with a random verified DB and
// saved synthetic material. The production API is read-only throughout.
func TestLiveControllerMaterialDelegationAndCollection(t *testing.T) {
	root := liveAcceptanceRoot(t)
	s, _, _ := trafficEvidenceServer(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	t.Cleanup(func() { cancel(); s.Close() })
	s.ctx = session.WithRuntimeResolver(ctx, s.resolveAgentRuntime)
	s.skillDir = filepath.Join(root, "skills")
	for _, task := range s.m.List() {
		_ = s.m.SetTaskPaused(task.ID, true)
		s.engine.Pause(task.ID, nil)
	}
	c, err := s.m.pg.CreateConversation("auto", "Isolated real model cooperation check", nil)
	if err != nil {
		t.Fatal(err)
	}
	frameCtx := s.prepareDelegationContext(s.ctx, c)
	// Construct and pause the synthetic owner task before loading the real
	// provider, so no task executor can start target work during setup.
	s.engine.SetReadiness(func() bool { return true })
	off := false
	row, err := s.startAgentTask(frameCtx, startAgentTaskArgs{RequestKey: "real-model-static-fixture", Description: "Local static material", Goal: "Explain supplied local calculation feature only", Scope: "Saved synthetic material only; no network target", ExecutionAgent: "worker", Acceptance: []string{"Static materials analyzed and returned"}, RecordTraffic: &off})
	if err != nil {
		t.Fatal(err)
	}
	task := s.m.ResolveTask(fmt.Sprint(row.TaskID))
	_ = s.m.SetTaskPaused(task.ID, true)
	s.engine.Pause(task.ID, nil)
	feature, err := s.m.pg.SaveResearchItem(ctx, row.TaskID, "feature", "local_calculator", 0, db.ResearchPayload{Title: "Local total calculator", State: "open", Purpose: "Compute a displayed total from quantity and unit price", NormalFlow: []string{"Form quantity and price -> Number conversion -> multiplication -> text display"}, Observed: "export function total(qty, price) { return Number(qty) * Number(price); }", Unknowns: []string{"No backend, component version, account or network request supplied"}})
	if err != nil {
		t.Fatal(err)
	}
	js := []byte("export function total(qty, price) { return Number(qty) * Number(price); }\n")
	tr := s.m.traffic.DB()
	if _, err = tr.Exec(`INSERT INTO exchanges(id,ts,host,method,url_template,url,status,content_type,req_len,resp_len,path) VALUES('live-local-js',1,'fixture.invalid','GET','/app.js','http://fixture.invalid/app.js',200,'text/javascript',0,?,'')`, len(js)); err != nil {
		t.Fatal(err)
	}
	if _, err = tr.Exec(`INSERT INTO exchange_bodies(id,resp_body) VALUES('live-local-js',?)`, js); err != nil {
		t.Fatal(err)
	}
	if _, err = tr.Exec(`INSERT INTO capture_lineage(traffic_id,binding_id,task_id,mode,peer,client_addr,flow_id,relation) VALUES('live-local-js','fixture',?,'channel','','','','channel_observed')`, row.TaskID); err != nil {
		t.Fatal(err)
	}
	profile := liveProfile(t)
	profileID, err := s.m.pg.SaveProfile(&profile)
	if err != nil {
		t.Fatal("isolated profile setup failed")
	}
	if err = s.m.pg.SetActiveProfile(profileID); err != nil {
		t.Fatal(err)
	}
	var runtime json.RawMessage
	liveSourceAPI(t, "/agent-runtime/settings", &runtime)
	if err = s.m.pg.SetSetting(nativeRuntimeSetting, string(runtime)); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"auto", "js_analyst", "component_analyst"} {
		var detail struct {
			Prompt     string `json:"prompt"`
			Visibility struct {
				Skill []string `json:"skill"`
			} `json:"visibility"`
		}
		liveSourceAPI(t, "/agents/"+key, &detail)
		local, e := s.m.pg.GetAgentByKey(key)
		if e != nil || local == nil {
			t.Fatal("isolated role missing")
		}
		if _, e = s.m.pg.SavePrompt(local.ID, detail.Prompt, "installed prompt for isolated verification", "live verification"); e != nil {
			t.Fatal(e)
		}
		_ = s.m.pg.SetAgentExecutor(key, "native")
		_ = s.m.pg.SetAgentRunSeconds(key, 240)
		_ = s.m.pg.SetAgentMaxTurns(key, 32)
		_ = s.m.pg.SetAgentVisibilityKind(local.ID, "mcp", nil)
		_ = s.m.pg.SetAgentSkillVisibility(local.ID, detail.Visibility.Skill)
	}
	wireAgentAugment(s.m.pg, s.skillDir, s.hostTools, s)
	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("isolated model unavailable")
	}
	if err = s.applyLLM(cfg); err != nil {
		t.Fatal("isolated model initialization failed")
	}
	prompt := fmt.Sprintf(`这是本机合成材料的调用验证，没有网络目标。现有正式任务 #%d 已暂停，请保持暂停，不创建、恢复、停止或验证任何目标。
本轮只验证 Auto 对两个独立顶级助手的交接、等待和收取。先 list_delegation_agents，再在同一轮提交两个 delegate_task_analysis：
1. js_analyst，task_id=%q，traffic_ids=["live-local-js"]，request_key="live-js-once"。要求只读交接文件，说明 total 的输入、转换和计算；将不足500字的 JSON 与简短 Markdown 保存为 js-analysis.json、js-analysis.md。无实际漏洞证据时不要编造漏洞，也不要发请求。
2. component_analyst，task_id=%q，record_ids=[%d]，request_key="live-component-once"。要求只分析 local_calculator 的用途、Number/乘法消费者链、未知，输出不足500字的 component-analysis.json 和简短 component-analysis.md。不猜后台组件，不启动验证。
两者已有独立输入，先派完再统一等待；不重派、不额外验收。子助手只需读 manifest 与实际输入文件，直接保存这两个小文件并给出简短结论，不需要读取额外技能参考或运行 Shell。
用 wait_agent_updates 同时关注两项助手，沿用工具返回的 watch.cursor；get_agent_result 收取两个真实完成结果和文件后，中文概括两项真实结论，最后输出 CONTROLLER_COOPERATION_OK。任务保持暂停。`, row.TaskID, task.ID, task.ID, feature.ID)
	started := time.Now()
	busy := s.convBusyKey(c.ID)
	s.chatMu.Lock()
	s.chatBusy[busy] = true
	s.chatMu.Unlock()
	s.runConversation(c, prompt, busy)
	deadline := time.NewTimer(260 * time.Second)
	defer deadline.Stop()
	tick := time.NewTicker(500 * time.Millisecond)
	defer tick.Stop()
	nextLog := time.Now().Add(20 * time.Second)
	for {
		s.chatMu.Lock()
		running := s.chatBusy[busy]
		s.chatMu.Unlock()
		if !running {
			break
		}
		if time.Now().After(nextLog) {
			jobs, _ := s.m.pg.ListAgentDelegations(c.ID)
			states := []string{}
			for _, j := range jobs {
				states = append(states, j.AgentKey+":"+j.State)
			}
			t.Logf("live cooperation %.0fs: %s", time.Since(started).Seconds(), strings.Join(states, ", "))
			nextLog = time.Now().Add(20 * time.Second)
		}
		select {
		case <-deadline.C:
			cancel()
			t.Fatal("bounded live cooperation check timed out")
		case <-ctx.Done():
			t.Fatal("live cooperation context ended")
		case <-tick.C:
		}
	}
	jobs, err := s.m.pg.ListAgentDelegations(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	result := map[string]any{"model": cfg.Model, "elapsed_seconds": time.Since(started).Seconds(), "production_task_database_writes": false, "target_network_requests": 0, "passed": false}
	defer func() {
		body, _ := json.MarshalIndent(result, "", "  ")
		_ = os.WriteFile(filepath.Join(root, "dist", "controller-reliability-20261114", "real-model-verification.json"), body, 0600)
	}()
	summaries := []map[string]any{}
	seen := map[string]bool{}
	for _, job := range jobs {
		validJSON, artifacts := 0, 0
		var refs []struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(job.Artifacts, &refs)
		for _, ref := range refs {
			body, e := os.ReadFile(filepath.Join(s.m.dir, "sessions", busy, filepath.FromSlash(ref.Path)))
			if e == nil && len(body) > 0 {
				artifacts++
				if strings.HasSuffix(ref.Path, ".json") && json.Valid(body) {
					validJSON++
				}
			}
		}
		summaries = append(summaries, map[string]any{"agent": job.AgentKey, "state": job.State, "delivered": job.Delivered, "artifacts": artifacts, "valid_json": validJSON})
		if seen[job.AgentKey] || job.State != "completed" || !job.Delivered || artifacts != 2 || validJSON != 1 {
			result["delegations"] = summaries
			t.Fatal("live assistant failed to complete and hand back its expected artifacts")
		}
		seen[job.AgentKey] = true
	}
	result["delegations"] = summaries
	if len(jobs) != 2 || !seen["js_analyst"] || !seen["component_analyst"] {
		t.Fatal("expected exactly one delegation to each specialist")
	}
	var spread float64
	_ = s.m.pg.QueryRow(`SELECT extract(epoch FROM max(created_at)-min(created_at)) FROM agent_delegations WHERE parent_conversation_id=$1`, c.ID).Scan(&spread)
	result["delegation_creation_gap_seconds"] = spread
	activities, _, err := s.m.pg.ConvActivityList(c.ID, 0, 1000)
	if err != nil {
		t.Fatal(err)
	}
	tools := map[string]int{}
	finalOK := false
	for _, a := range activities {
		if a.Kind == "tool_use" {
			tools[a.Tool]++
		}
		if a.Kind == "result" {
			detail, _ := s.m.pg.ConvActivityDetail(c.ID, a.ID)
			finalOK = !a.IsError && strings.Contains(detail, "CONTROLLER_COOPERATION_OK")
		}
	}
	result["auto_tool_calls"] = tools
	result["final_answer_verified"] = finalOK
	result["task_stayed_paused"] = task.lifecycleSnapshot().Paused
	if !finalOK || !task.lifecycleSnapshot().Paused {
		t.Fatal("Auto did not summarize completed results while preserving the paused fixture")
	}
	result["passed"] = true
	t.Logf("actual model cooperation completed in %.1fs, two delegation creations %.3fs apart", time.Since(started).Seconds(), spread)
}
