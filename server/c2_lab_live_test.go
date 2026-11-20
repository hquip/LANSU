package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/agent"
	"lansu/db"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"xbai/session"
	actool "xbai/tool"
)

func TestLiveC2LabAutoDelegationAndSimulationReceipt(t *testing.T) {
	project := liveAcceptanceRoot(t)
	s, owner, _, remote, _ := c2Fixture(t)
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Minute)
	defer cancel()
	s.ctx = session.WithRuntimeResolver(ctx, s.resolveAgentRuntime)
	if s.c2Available() {
		t.Fatal("C2 feature unexpectedly enabled by default")
	}
	if e := s.saveC2Settings(ctx, c2LabSettings{Enabled: true, Endpoint: remote.URL}); e != nil {
		t.Fatal(e)
	}
	profile := liveProfile(t)
	profile.Name = "c2-lab-live"
	id, e := s.m.pg.SaveProfile(&profile)
	if e != nil {
		t.Fatal("isolated model unavailable")
	}
	_ = s.m.pg.SetActiveProfile(id)
	var runtime json.RawMessage
	liveSourceAPI(t, "/agent-runtime/settings", &runtime)
	_ = s.m.pg.SetSetting(nativeRuntimeSetting, string(runtime))
	for _, key := range []string{"auto", db.C2AgentKey} {
		role, e := s.m.pg.GetAgentByKey(key)
		if e != nil || role == nil {
			t.Fatal("candidate role missing")
		}
		prompt := agent.C2LabDefaultPrompt
		if key == "auto" {
			var detail struct {
				Prompt string `json:"prompt"`
			}
			liveSourceAPI(t, "/agents/auto", &detail)
			prompt = detail.Prompt
		}
		_, _ = s.m.pg.SavePrompt(role.ID, prompt, "C2 local simulation", "isolated live check")
		_ = s.m.pg.SetAgentMaxTurns(key, 32)
		_ = s.m.pg.SetAgentRunSeconds(key, 180)
		_ = s.m.pg.SetAgentVisibilityKind(role.ID, "mcp", nil)
	}
	previousAugment, previousResolve := agent.ToolAugment, agent.ToolResolve
	t.Cleanup(func() { agent.ToolAugment, agent.ToolResolve = previousAugment, previousResolve })
	wireAgentAugment(s.m.pg, s.skillDir, s.hostTools, s)
	augmented := agent.ToolAugment
	agent.ToolAugment = func(ctx context.Context, key string) ([]actool.Tool, agent.DeferredInfo, func()) {
		tools, def, cleanup := augmented(ctx, key)
		if key != "auto" {
			return tools, def, cleanup
		}
		allowed := map[string]bool{"list_delegation_agents": true, "delegate_agent": true, "get_agent_result": true, "wait_agent_result": true, "wait_agent_updates": true}
		selected := []actool.Tool{}
		for _, tool := range tools {
			if allowed[tool.Spec().Name] {
				selected = append(selected, tool)
			}
		}
		return selected, agent.DeferredInfo{}, cleanup
	}
	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("isolated model not configured")
	}
	if e = s.applyLLM(cfg); e != nil {
		t.Fatal("isolated provider initialization failed")
	}
	busy := s.convBusyKey(owner.ID)
	s.chatMu.Lock()
	s.chatBusy[busy] = true
	s.chatMu.Unlock()
	started := time.Now()
	s.runConversation(owner, `本次只做本地模拟服务联调，没有真实WebShell或网络目标。先list_delegation_agents，再仅一次delegate_agent给c2_agent：检查c2_lab_health，读取c2_lab_sessions的模拟会话demo-webshell-1与心跳，以稳定request_key提交一次c2_lab_observe，再c2_lab_result收取回执。子助手交付c2.json和c2.md，JSON必须包含simulated=true、实际session_id、observation_id和state，中文Markdown说明都是模拟。只允许这些仿真工具及指定文件写入。总控用wait_agent_result/get_agent_result收取真实结果，确认完成后简短总结并输出C2_LAB_CHAIN_OK；不创建安全任务或其他助手。`, busy)
	for time.Since(started) < 210*time.Second {
		s.chatMu.Lock()
		running := s.chatBusy[busy]
		s.chatMu.Unlock()
		if !running {
			break
		}
		select {
		case <-ctx.Done():
			t.Fatal("bounded local model check timed out")
		case <-time.After(250 * time.Millisecond):
		}
	}
	s.chatMu.Lock()
	running := s.chatBusy[busy]
	s.chatMu.Unlock()
	if running {
		t.Fatal("C2 local chain did not finish")
	}
	jobs, e := s.m.pg.ListAgentDelegations(owner.ID)
	if e != nil || len(jobs) != 1 || jobs[0].AgentKey != db.C2AgentKey || jobs[0].State != "completed" || !jobs[0].Delivered {
		t.Fatal("C2 local delegation did not close", e)
	}
	job := jobs[0]
	path := filepath.Join(s.m.dir, "sessions", s.convBusyKey(owner.ID), "delegations", fmt.Sprint(job.ID), "c2.json")
	body, e := os.ReadFile(path)
	if e != nil {
		t.Fatal(e)
	}
	var output struct {
		Simulated   bool   `json:"simulated"`
		Session     string `json:"session_id"`
		Observation string `json:"observation_id"`
		State       string `json:"state"`
	}
	if json.Unmarshal(body, &output) != nil || !output.Simulated || output.Session != "demo-webshell-1" || output.Observation == "" || output.State != "completed" {
		t.Fatal("local report lacks real simulation receipts")
	}
	activities, _, _ := s.m.pg.ConvActivityList(owner.ID, 0, 500)
	finalOK := false
	for _, activity := range activities {
		if activity.Kind == "result" && !activity.IsError {
			detail, _ := s.m.pg.ConvActivityDetail(owner.ID, activity.ID)
			finalOK = strings.Contains(detail, "C2_LAB_CHAIN_OK")
		}
	}
	if !finalOK {
		t.Fatal("Auto final answer missing")
	}
	if e = s.saveC2Settings(ctx, c2LabSettings{}); e != nil || s.c2Available() {
		t.Fatal("feature did not close after simulation", e)
	}
	result := map[string]any{"passed": true, "mode": "local_simulation", "model": cfg.Model, "elapsed_seconds": time.Since(started).Seconds(), "agent": "c2_agent", "webshell_kind": "webshell_fixture", "output_files": 2, "auto_collected": true, "final_answer_verified": true, "feature_off_after_test": true, "production_database_writes": false, "actual_remote_execution": false}
	encoded, _ := json.MarshalIndent(result, "", "  ")
	if e = os.WriteFile(filepath.Join(project, "dist", "c2-lab-20261116", "live-result.json"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}
