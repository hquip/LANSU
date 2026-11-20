package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/agent"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"xbai/session"
	actool "xbai/tool"
)

func TestLiveControllerWaitOnlyDrainsLargeOwnedDelivery(t *testing.T) {
	project := liveAcceptanceRoot(t)
	s, job, _ := completedJSControllerFixture(t, 24)
	task := s.m.ResolveTask(fmt.Sprint(*job.AnalysisTaskID))
	if task == nil {
		t.Fatal("fixture task absent")
	}
	_ = s.m.SetTaskPaused(task.ID, true)
	s.engine.Pause(task.ID, nil)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	s.ctx = session.WithRuntimeResolver(ctx, s.resolveAgentRuntime)
	profile := liveProfile(t)
	profile.Name = "controller-drain-focused"
	id, e := s.m.pg.SaveProfile(&profile)
	if e != nil {
		t.Fatal("isolated model unavailable")
	}
	_ = s.m.pg.SetActiveProfile(id)
	var runtime json.RawMessage
	liveSourceAPI(t, "/agent-runtime/settings", &runtime)
	_ = s.m.pg.SetSetting(nativeRuntimeSetting, string(runtime))
	owner, e := s.m.pg.GetConversation(job.ParentConversationID)
	if e != nil {
		t.Fatal(e)
	}
	role, e := s.m.pg.GetAgentByKey("auto")
	if e != nil {
		t.Fatal(e)
	}
	body, e := os.ReadFile(filepath.Join(project, "deploy/agent-modes/prompts/auto.md"))
	if e != nil {
		t.Fatal(e)
	}
	_, _ = s.m.pg.SavePrompt(role.ID, string(body), "Controller delivery candidate", "isolated check")
	_ = s.m.pg.SetAgentMaxTurns("auto", 24)
	_ = s.m.pg.SetAgentRunSeconds("auto", 240)
	oldAugment, oldResolve := agent.ToolAugment, agent.ToolResolve
	t.Cleanup(func() { agent.ToolAugment, agent.ToolResolve = oldAugment, oldResolve })
	wireAgentAugment(s.m.pg, s.skillDir, s.hostTools, s)
	augment := agent.ToolAugment
	agent.ToolAugment = func(ctx context.Context, key string) ([]actool.Tool, agent.DeferredInfo, func()) {
		tools, _, cleanup := augment(ctx, key)
		selected := []actool.Tool{}
		for _, tool := range tools {
			if tool.Spec().Name == "wait_agent_updates" {
				selected = append(selected, tool)
			}
		}
		return selected, agent.DeferredInfo{}, cleanup
	}
	cfg, ok := s.loadLLMConfig()
	if !ok {
		t.Fatal("model config absent")
	}
	if e = s.applyLLM(cfg); e != nil {
		t.Fatal("model init failed")
	}
	busy := s.convBusyKey(owner.ID)
	s.chatMu.Lock()
	s.chatBusy[busy] = true
	s.chatMu.Unlock()
	started := time.Now()
	defer func() {
		stored, _ := s.m.pg.AgentDelegation(job.ID)
		reads, _ := s.m.pg.JSMaterialReads(context.Background(), job.ID)
		activities, _, _ := s.m.pg.ConvActivityList(owner.ID, 0, 500)
		counts := map[string]int{}
		errors := 0
		for _, activity := range activities {
			if activity.Kind == "tool_use" {
				counts[activity.Tool]++
			}
			if activity.IsError {
				errors++
			}
		}
		value := map[string]any{"elapsed_seconds": time.Since(started).Seconds(), "delivered": stored != nil && stored.Delivered, "read_progress": reads["__delivery_js__"], "tool_calls": counts, "error_activities": errors}
		encoded, _ := json.MarshalIndent(value, "", "  ")
		_ = os.WriteFile(filepath.Join(project, "dist", "controller-drain-20261116", "focused-diagnostics.json"), encoded, 0600)
	}()
	s.runConversation(owner, "这是隔离的软件回收验证，没有网络目标，原任务保持暂停。本会话已有一份较长JS结构化交付。你只使用wait_agent_updates反复取得delivery，默认自动续读，直到ready_result_ids为空且交付complete=true。不要创建任何任务或委派，不改变原任务状态。然后简短说明已读全，输出CONTROLLER_DRAIN_OK。", busy)
	lastLog := time.Now()
	for time.Since(started) < 250*time.Second {
		s.chatMu.Lock()
		running := s.chatBusy[busy]
		s.chatMu.Unlock()
		if !running {
			break
		}
		if time.Since(lastLog) > 25*time.Second {
			reads, _ := s.m.pg.JSMaterialReads(context.Background(), job.ID)
			progress := reads["__delivery_js__"]
			t.Logf("controller drain %.0fs: read=%d/%d complete=%t", time.Since(started).Seconds(), progress.ReadBytes, progress.Total, progress.Complete)
			lastLog = time.Now()
		}
		select {
		case <-ctx.Done():
			t.Fatal("focused model check timed out")
		case <-time.After(250 * time.Millisecond):
		}
	}
	s.chatMu.Lock()
	running := s.chatBusy[busy]
	s.chatMu.Unlock()
	if running {
		t.Fatal("controller failed to finish")
	}
	stored, e := s.m.pg.AgentDelegation(job.ID)
	if e != nil || !stored.Delivered {
		t.Fatal("large result was not fully collected", e)
	}
	reads, e := s.m.pg.JSMaterialReads(ctx, job.ID)
	if e != nil || !reads["__delivery_js__"].Complete || reads["__delivery_js__"].ReadBytes <= 16384 {
		t.Fatal("read coverage incomplete", e)
	}
	activities, _, _ := s.m.pg.ConvActivityList(owner.ID, 0, 500)
	waits := 0
	final := false
	for _, activity := range activities {
		if activity.Kind == "tool_use" {
			if activity.Tool != "wait_agent_updates" {
				t.Fatal("controller used a fallback reader")
			}
			waits++
		}
		if activity.Kind == "result" && !activity.IsError {
			detail, _ := s.m.pg.ConvActivityDetail(owner.ID, activity.ID)
			final = strings.Contains(detail, "CONTROLLER_DRAIN_OK")
		}
	}
	if waits < 3 || !final || !task.lifecycleSnapshot().Paused {
		t.Fatal("wait-only recovery or lifecycle check failed")
	}
	result := map[string]any{"passed": true, "elapsed_seconds": time.Since(started).Seconds(), "bytes_read": reads["__delivery_js__"].ReadBytes, "wait_calls": waits, "get_agent_result_calls": 0, "delivered": stored.Delivered, "final_answer_verified": final, "original_task_paused": true, "production_writes": false}
	encoded, _ := json.MarshalIndent(result, "", "  ")
	if e = os.WriteFile(filepath.Join(project, "dist", "controller-drain-20261116", "live-focused.json"), encoded, 0600); e != nil {
		t.Fatal(e)
	}
}
