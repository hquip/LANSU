package agentcore

import (
	"context"
	"encoding/json"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"xbai/acceptance"
	"xbai/config"
	"xbai/dispatch"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

func TestNestedAgentTreeRespectsOneGlobalSlot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	runtime := dispatch.New(dispatch.Limits{Agents: 1, Models: 1, MaxNodes: 10}, "")
	ctx = dispatch.WithRuntime(ctx, runtime)
	var mu sync.Mutex
	counts := map[string]int{}
	provider := llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		goal := ""
		for _, v := range m {
			if v.Role == "user" {
				goal = v.Content
				break
			}
		}
		mu.Lock()
		counts[goal]++
		n := counts[goal]
		mu.Unlock()
		if n == 1 && goal == "main" {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "parent", Name: "subagent_parallel", Arguments: `{"tasks":[{"goal":"child-parent","acceptance":{"output_contains":"ok"}}]}`}}}, nil
		}
		if n == 1 && goal == "child-parent" {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "children", Name: "subagent_parallel", Arguments: `{"tasks":[{"id":"g1","goal":"grandchild-one","acceptance":{"output_contains":"ok"}},{"id":"g2","goal":"grandchild-two","acceptance":{"output_contains":"ok"}}]}`}}}, nil
		}
		return &llm.Turn{Content: "ok"}, nil
	})
	result := Engine{}.Run(ctx, Request{SessionID: "root", LLM: config.LLMConfig{Enabled: true, Model: "fixture", MaxSteps: 4}, Provider: provider, Tools: tool.NewRegistry(), Subagents: true, SubagentMaxDepth: 2, MaxParallelSubagents: 3, SystemPrompt: "system", Goal: "main", Acceptance: acceptance.Spec{OutputContains: "ok"}, Approver: permission.NewTerminalApprover(permission.ModeAuto, nil, nil)})
	if result.Err != nil || !result.Verification.Passed {
		t.Fatalf("nested workflow %+v", result)
	}
	s := dispatch.Snapshot(ctx)
	if s.PeakAgents != 1 || s.PeakModels != 1 || s.Nodes != 4 || s.ActiveAgents != 0 {
		t.Fatalf("global pool not respected %+v", s)
	}
}
func TestAsyncChildStatusWaitAndFileAcceptance(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	workspace, data := t.TempDir(), t.TempDir()
	runtime := dispatch.New(dispatch.Limits{Agents: 1, Models: 1}, filepath.Join(data, "agents"))
	ctx = dispatch.WithRuntime(ctx, runtime)
	var mu sync.Mutex
	counts := map[string]int{}
	var childID string
	provider := llm.ProviderFunc(func(_ context.Context, m []llm.ChatMessage, _ []llm.ToolSpec) (*llm.Turn, error) {
		goal := ""
		for _, v := range m {
			if v.Role == "user" {
				goal = v.Content
				break
			}
		}
		mu.Lock()
		defer mu.Unlock()
		counts[goal]++
		n := counts[goal]
		if goal == "child" {
			if n == 1 {
				return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "write", Name: "workspace_write_file", Arguments: `{"path":"result.txt","content":"child result"}`}}}, nil
			}
			return &llm.Turn{Content: "ok"}, nil
		}
		if n == 1 {
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "start", Name: "subagent_start", Arguments: `{"goal":"child","acceptance":{"files":[{"path":"result.txt","contains":"child result"}]}}`}}}, nil
		}
		for _, v := range m {
			if v.Role == "tool" && v.ToolCallID == "start" {
				var payload struct {
					ID string `json:"id"`
				}
				json.Unmarshal([]byte(v.Content), &payload)
				childID = payload.ID
			}
		}
		if n == 2 {
			b, _ := json.Marshal(map[string]string{"id": childID})
			return &llm.Turn{ToolCalls: []llm.ToolCall{{ID: "wait", Name: "subagent_wait", Arguments: string(b)}}}, nil
		}
		return &llm.Turn{Content: "ok"}, nil
	})
	registry := tool.NewRegistry()
	RegisterCLIWorkspaceTools(registry, workspace, CLIProfileCode)
	result := Engine{}.Run(ctx, Request{SessionID: "root", LLM: config.LLMConfig{Enabled: true, Model: "fixture", MaxSteps: 5}, Provider: provider, Tools: registry, Subagents: true, SubagentWorkspace: "isolated", ToolProfile: CLIProfileCode, WorkspaceRoot: workspace, DataDir: data, SessionDir: filepath.Join(data, "sessions"), SystemPrompt: "system", Goal: "main", Acceptance: acceptance.Spec{Files: []acceptance.Artifact{{Path: "result.txt", Contains: "child result"}}}, Approver: permission.NewTerminalApprover(permission.ModeAuto, nil, nil)})
	if result.Err != nil || !result.Verification.Passed || childID == "" {
		t.Fatalf("async workflow err=%v final=%s", result.Err, result.Final)
	}
	record, e := runtime.Registry.Get(childID)
	if e != nil || record.State != "completed" || !record.Verified || record.SideEffects < 1 {
		t.Fatalf("child state %+v %v", record, e)
	}
	if !strings.Contains(record.Output, "ok") {
		t.Fatal("child result not observable")
	}
}
