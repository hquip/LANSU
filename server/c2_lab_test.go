package server

import (
	"context"
	"encoding/json"
	"fmt"
	"lansu/c2lab"
	"lansu/db"
	"lansu/intercept"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"xbai/llm"
	"xbai/scope"
)

func c2Fixture(t *testing.T) (*Server, *db.Conversation, context.Context, *httptest.Server, *atomic.Int64) {
	t.Helper()
	s, c, ctx := managedTaskFixture(t)
	fixture := c2lab.NewSimulator()
	if e := fixture.Register("demo-webshell-1", "本地模拟WebShell"); e != nil {
		t.Fatal(e)
	}
	hits := &atomic.Int64{}
	remote := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits.Add(1); fixture.ServeHTTP(w, r) }))
	t.Cleanup(remote.Close)
	return s, c, ctx, remote, hits
}
func c2Tool(t *testing.T, s *Server, ctx context.Context, name string, args any) (string, error) {
	t.Helper()
	body, _ := json.Marshal(args)
	for _, tool := range s.c2LabTools() {
		if tool.Spec().Name == name {
			return tool.Call(ctx, string(body), scope.Scope{})
		}
	}
	t.Fatal("missing C2 lab tool")
	return "", nil
}
func TestC2LabDefaultOffBlocksDiscoveryDispatchDirectCallsAndDBBypass(t *testing.T) {
	s, owner, ctx, remote, hits := c2Fixture(t)
	cfg, e := s.c2Settings()
	if e != nil || cfg.Enabled {
		t.Fatal("feature not off by default", e)
	}
	if _, e = s.startAgentDelegation(ctx, db.C2AgentKey, "native", "Read local fixture", nil, nil); e == nil {
		t.Fatal("disabled feature dispatched")
	}
	var before int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM agent_delegations`).Scan(&before)
	if _, e = s.m.pg.Exec(`UPDATE agents SET enabled=true WHERE key=$1`, db.C2AgentKey); e != nil {
		t.Fatal(e)
	}
	_, frame, _ := s.delegationCaller(ctx)
	if _, e = s.m.pg.CreateAgentDelegation(ctx, owner.ID, owner.ID, frame.RunID, 1, db.C2AgentKey, "native", "Bypass fixture", nil, nil); e == nil {
		t.Fatal("DB admission bypassed global feature switch")
	}
	for _, tool := range s.delegationTools() {
		if tool.Spec().Name == "list_delegation_agents" {
			text, e := tool.Call(ctx, `{}`, scope.Scope{})
			if e != nil || strings.Contains(text, `"key":"c2_agent"`) {
				t.Fatal("disabled role advertised", e)
			}
		}
	}
	child, e := s.m.pg.CreateConversation(db.C2AgentKey, "Disabled direct entry", nil)
	if e != nil {
		t.Fatal(e)
	}
	childCtx := s.prepareDelegationContext(s.ctx, child)
	if _, e = c2Tool(t, s, childCtx, "c2_lab_health", map[string]any{}); e == nil {
		t.Fatal("disabled direct tool reached endpoint")
	}
	if e = s.saveC2Settings(ctx, c2LabSettings{Enabled: false, Endpoint: remote.URL}); e != nil {
		t.Fatal(e)
	}
	calls := 0
	setRetestProvider(s, retestProvider{complete: func(context.Context, llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		calls++
		return llm.ChatMessage{}, "", llm.TokenUsage{}, nil
	}})
	runCtx, cancel := context.WithCancelCause(s.ctx)
	if e = s.runConversationTurn(runCtx, cancel, child, "Do local work", s.convBusyKey(child.ID)); e == nil {
		t.Fatal("disabled direct conversation ran")
	}
	if calls != 0 || hits.Load() != 0 {
		t.Fatal("disabled feature made model or adapter calls")
	}
	var after int
	_ = s.m.pg.QueryRow(`SELECT count(*) FROM agent_delegations`).Scan(&after)
	if after != before {
		t.Fatal("disabled feature created a delegation")
	}
}
func TestC2LabQueueRechecksSwitchAndEnableDoesNotResetOnSeed(t *testing.T) {
	s, _, ctx, remote, hits := c2Fixture(t)
	if e := s.saveC2Settings(ctx, c2LabSettings{Enabled: true, Endpoint: remote.URL}); e != nil {
		t.Fatal(e)
	}
	if e := s.seedC2Lab(); e != nil || !s.c2Available() {
		t.Fatal("seeding reset enabled configuration", e)
	}
	s.delegationOnce.Do(func() { s.delegationSlots = make(chan struct{}, 1) })
	s.delegationSlots <- struct{}{}
	job, e := s.startAgentDelegation(ctx, db.C2AgentKey, "native", "Read fixture", nil, nil)
	if e != nil {
		t.Fatal(e)
	}
	if e = s.saveC2Settings(ctx, c2LabSettings{Enabled: false, Endpoint: remote.URL}); e != nil {
		t.Fatal(e)
	}
	<-s.delegationSlots
	deadline := time.Now().Add(4 * time.Second)
	for time.Now().Before(deadline) {
		job, _ = s.m.pg.AgentDelegation(job.ID)
		if job.State == "cancelled" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if job.State != "cancelled" || hits.Load() != 0 {
		t.Fatalf("disabled queued role started: %s", job.State)
	}
}
func TestC2LabEnabledLocalToolsAreScopedAndSwitchStopsSubsequentCalls(t *testing.T) {
	s, _, ctx, remote, hits := c2Fixture(t)
	if e := s.saveC2Settings(ctx, c2LabSettings{Enabled: true, Endpoint: remote.URL}); e != nil {
		t.Fatal(e)
	}
	if _, e := c2Tool(t, s, ctx, "c2_lab_health", map[string]any{}); e == nil {
		t.Fatal("controller directly accessed C2-only tool")
	}
	child, e := s.m.pg.CreateConversation(db.C2AgentKey, "Enabled local entry", nil)
	if e != nil {
		t.Fatal(e)
	}
	childCtx := s.prepareDelegationContext(s.ctx, child)
	for _, name := range []string{"c2_lab_health", "c2_lab_sessions"} {
		if _, e = c2Tool(t, s, childCtx, name, map[string]any{}); e != nil {
			t.Fatal(e)
		}
	}
	result, e := c2Tool(t, s, childCtx, "c2_lab_observe", map[string]any{"session_id": "demo-webshell-1", "request_key": "stable"})
	if e != nil {
		t.Fatal(e)
	}
	var value c2lab.Envelope
	if e = json.Unmarshal([]byte(result), &value); e != nil || value.Observation == nil {
		t.Fatal(e)
	}
	if _, e = c2Tool(t, s, childCtx, "c2_lab_result", map[string]any{"observation_id": value.Observation.ID}); e != nil {
		t.Fatal(e)
	}
	before := hits.Load()
	if e = s.saveC2Settings(ctx, c2LabSettings{}); e != nil {
		t.Fatal(e)
	}
	if _, e = c2Tool(t, s, childCtx, "c2_lab_sessions", map[string]any{}); e == nil || hits.Load() != before {
		t.Fatal("disabled feature continued adapter calls")
	}
}

func TestC2LabAutoDelegationFixtureAndResultLoop(t *testing.T) {
	s, owner, ctx, remote, _ := c2Fixture(t)
	if e := s.saveC2Settings(ctx, c2LabSettings{Enabled: true, Endpoint: remote.URL}); e != nil {
		t.Fatal(e)
	}
	turns := map[int64]int{}
	var turnsMu sync.Mutex
	setRetestProvider(s, retestProvider{complete: func(ctx context.Context, request llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		id := intercept.ConvIDFromContext(ctx)
		turnsMu.Lock()
		current := turns[id]
		turns[id]++
		turnsMu.Unlock()
		conversation, e := s.m.pg.GetConversation(id)
		if e != nil || conversation == nil {
			return llm.ChatMessage{}, "", llm.TokenUsage{}, fmt.Errorf("fixture conversation missing")
		}
		name := ""
		var args any
		if conversation.AgentKey == db.C2AgentKey {
			for _, tool := range request.Tools {
				if tool.Name == "Bash" || tool.Name == "WebFetch" || tool.Name == "delegate_agent" || strings.HasPrefix(tool.Name, "mcp__") {
					t.Errorf("C2 fixture received an unrelated execution tool: %s", tool.Name)
				}
			}
			switch current {
			case 0:
				name = "c2_lab_health"
				args = map[string]any{}
			case 1:
				name = "c2_lab_sessions"
				args = map[string]any{}
			case 2:
				name = "c2_lab_observe"
				args = map[string]any{"session_id": "demo-webshell-1", "request_key": "observe-once"}
			case 3:
				name = "c2_lab_result"
				args = map[string]any{"observation_id": "observation-1"}
			case 4:
				name = "Write"
				args = map[string]any{"file_path": "c2.json", "content": "{\"simulated\":true,\"state\":\"completed\",\"observation_id\":\"observation-1\"}"}
			case 5:
				name = "Write"
				args = map[string]any{"file_path": "c2.md", "content": "# 本地仿真\n模拟会话上线、心跳和观测回执已核对。"}
			default:
				return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("本地仿真会话和观测回执已完成，结果文件已交付。")}), "end_turn", llm.TokenUsage{}, nil
			}
		} else {
			switch current {
			case 0:
				name = "list_delegation_agents"
				args = map[string]any{}
			case 1:
				name = "delegate_agent"
				args = map[string]any{"agent_key": db.C2AgentKey, "instruction": "核对本地模拟会话、心跳与观测回执，交付c2.json和c2.md", "output_files": []string{"c2.json", "c2.md"}}
			case 2:
				jobs, _ := s.m.pg.ListAgentDelegations(owner.ID)
				if len(jobs) != 1 {
					return llm.ChatMessage{}, "", llm.TokenUsage{}, fmt.Errorf("fixture job missing")
				}
				name = "wait_agent_result"
				args = map[string]any{"delegation_id": jobs[0].ID, "wait_seconds": 3}
			default:
				return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("模拟C2联调通过：会话、心跳、观测及交付已收取。")}), "end_turn", llm.TokenUsage{}, nil
			}
		}
		body, _ := json.Marshal(args)
		return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: fmt.Sprintf("%d-%d", id, current), Name: name, Input: body}}), "tool_use", llm.TokenUsage{}, nil
	}})
	s.chatAgent.SetConversationHooks(s.delegationHooks)
	busy := s.convBusyKey(owner.ID)
	s.chatMu.Lock()
	s.chatBusy[busy] = true
	s.chatMu.Unlock()
	s.runConversation(owner, "执行本地C2模拟联调并收取结果", busy)
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		jobs, _ := s.m.pg.ListAgentDelegations(owner.ID)
		s.chatMu.Lock()
		running := s.chatBusy[busy]
		s.chatMu.Unlock()
		if len(jobs) == 1 && jobs[0].State == "completed" && jobs[0].Delivered && !running {
			activities, _, e := s.m.pg.ConvActivityList(owner.ID, 0, 100)
			if e != nil {
				t.Fatal(e)
			}
			for _, activity := range activities {
				if activity.Kind == "result" && !activity.IsError && strings.Contains(activity.Summary, "模拟C2联调通过") {
					return
				}
			}
			t.Fatal("Auto ended without a verified final answer")
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("Auto to C2 fixture to Auto loop did not complete")
}
