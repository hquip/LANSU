package session_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync/atomic"
	"testing"

	"xbai/config"
	"xbai/llm"
	"xbai/permission"
	"xbai/session"
	"xbai/tool"
)

func unavailableSandbox(t *testing.T) session.RuntimeOptions {
	t.Helper()
	cfg := session.DefaultRuntimeOptions()
	cfg.Subagents = false
	cfg.Sandbox = config.SandboxConfig{Backend: "docker", Worker: filepath.Join(t.TempDir(), "missing-worker"), Image: "unused-fixture", Network: "none", MemoryMB: 256, TimeoutSeconds: 15}
	return cfg
}

func TestControllerStartupSkipsUnusedWorkspaceSandbox(t *testing.T) {
	cfg := unavailableSandbox(t)
	var toolsCalled, modelCalls atomic.Int32
	progressSeen := false
	control := tool.Define(tool.Definition{Name: "list_tasks", Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		toolsCalled.Add(1)
		return tool.Text("no tasks"), nil
	}})
	p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		if !progressSeen {
			t.Error("model request started without visible progress")
		}
		if modelCalls.Add(1) == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "list", Name: "list_tasks", Input: json.RawMessage(`{}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
	}}
	s := session.NewSession(session.Options{Runtime: &cfg, Provider: p, Tools: []tool.Tool{control}, RequireShellSandbox: true, NonStreaming: true, WorkingDir: t.TempDir(), PermissionMode: permission.ModeTrusted, DisableBackgroundTasks: true, MaxTurns: 3})
	defer s.Close()
	for event, err := range s.Prompt(context.Background(), "list tasks") {
		if err != nil {
			t.Fatal(err)
		}
		if event.Kind == session.KindProgress {
			progressSeen = true
		}
		if event.Terminal != nil && event.Terminal.Err != nil {
			t.Fatal(event.Terminal.Err)
		}
	}
	if toolsCalled.Load() != 1 || modelCalls.Load() != 2 {
		t.Fatalf("controller did not complete: tools=%d model=%d", toolsCalled.Load(), modelCalls.Load())
	}
}

func TestWorkspaceStartupStillFailsClosedBeforeModel(t *testing.T) {
	for _, name := range []string{"Bash", "Read", "shell_exec", "workspace_run_command"} {
		t.Run(name, func(t *testing.T) {
			cfg := unavailableSandbox(t)
			called := false
			p := provider{call: func(llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
				called = true
				return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("unexpected")}), "end_turn", llm.TokenUsage{}, nil
			}}
			local := tool.Define(tool.Definition{Name: name, Schema: map[string]any{"type": "object"}})
			s := session.NewSession(session.Options{Runtime: &cfg, Provider: p, Tools: []tool.Tool{local}, NonStreaming: true, WorkingDir: t.TempDir(), DisableBackgroundTasks: true})
			defer s.Close()
			progressSeen, failed := false, false
			for event := range s.Prompt(context.Background(), "work") {
				if event.Kind == session.KindProgress {
					progressSeen = true
				}
				if event.Terminal != nil && event.Terminal.Err != nil {
					failed = true
				}
			}
			if called || !failed || !progressSeen {
				t.Fatalf("workspace probe must remain mandatory: model=%v failed=%v progress=%v", called, failed, progressSeen)
			}
		})
	}
}

func TestExternalControllerStartupSkipsUnusedWorkspaceSandbox(t *testing.T) {
	cfg := unavailableSandbox(t)
	control := tool.Define(tool.Definition{Name: "list_tasks", Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		return tool.Text("typed-result"), nil
	}})
	host, err := session.NewHostTools(context.Background(), session.Options{Runtime: &cfg, Tools: []tool.Tool{control}, RequireShellSandbox: true, WorkingDir: t.TempDir(), PermissionMode: permission.ModeTrusted})
	if err != nil {
		t.Fatal(err)
	}
	defer host.Close()
	result, err := host.Call(context.Background(), "list_tasks", json.RawMessage(`{}`), "controller")
	if err != nil || result.Flatten() != "typed-result" {
		t.Fatalf("external controller failed: result=%v err=%v", result, err)
	}
	_, err = session.NewHostTools(context.Background(), session.Options{Runtime: &cfg, Tools: tool.DefaultTools(), WorkingDir: t.TempDir()})
	if err == nil {
		t.Fatal("external workspace executor bypassed mandatory isolation")
	}
}
