package session_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"xbai/llm"
	"xbai/permission"
	"xbai/session"
	"xbai/tool"
)

func TestRequiredSandboxDoesNotOfferOrExecuteHostProcesses(t *testing.T) {
	for _, name := range []string{"Bash", "shell_open", "shell_send"} {
		t.Run(name, func(t *testing.T) {
			var effects atomic.Int32
			calls := 0
			p := provider{call: func(r llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
				for _, spec := range r.Tools {
					if spec.Name == "Bash" || strings.HasPrefix(spec.Name, "shell_") {
						t.Errorf("host process tool was advertised: %s", spec.Name)
					}
				}
				calls++
				if calls == 1 {
					return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "stale-call", Name: name, Input: json.RawMessage(`{"command":"must not execute"}`)}}), "tool_use", llm.TokenUsage{}, nil
				}
				return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
			}}
			host := tool.Define(tool.Definition{Name: name, Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
				effects.Add(1)
				return tool.Text("host effect"), nil
			}})
			cfg := session.DefaultRuntimeOptions()
			cfg.Subagents = false
			s := session.NewSession(session.Options{Provider: p, Runtime: &cfg, RequireShellSandbox: true, Tools: []tool.Tool{host}, PermissionMode: permission.ModeTrusted, WorkingDir: t.TempDir(), NonStreaming: true, MaxTurns: 3})
			defer s.Close()
			for event, err := range s.Prompt(context.Background(), "test host boundary") {
				if err != nil || event.Terminal != nil && event.Terminal.Err != nil {
					t.Fatalf("session failed: %v %+v", err, event.Terminal)
				}
			}
			if effects.Load() != 0 {
				t.Fatal("trusted mode bypassed required OS isolation")
			}
		})
	}
}

func TestExplicitHostProfileAllowsDirectShellExecution(t *testing.T) {
	var effects atomic.Int32
	calls := 0
	p := provider{call: func(r llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		sawBash := false
		for _, spec := range r.Tools {
			if spec.Name == "Bash" {
				sawBash = true
			}
		}
		if !sawBash {
			t.Error("expected Bash to be advertised under explicit host profile")
		}
		calls++
		if calls == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "host-ok", Name: "Bash", Input: json.RawMessage(`{"command":"echo ok"}`)}}), "tool_use", llm.TokenUsage{}, nil
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
	}}
	host := tool.Define(tool.Definition{Name: "Bash", Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *tool.ExecutionContext) (tool.Result, error) {
		effects.Add(1)
		return tool.Text("host-direct-ok"), nil
	}})
	cfg := session.DefaultRuntimeOptions()
	cfg.Subagents = false
	cfg.Sandbox.Backend = "disabled"
	cfg.Sandbox.Profile = "host"
	s := session.NewSession(session.Options{Provider: p, Runtime: &cfg, RequireShellSandbox: true, Tools: []tool.Tool{host}, PermissionMode: permission.ModeTrusted, WorkingDir: t.TempDir(), NonStreaming: true, MaxTurns: 3})
	defer s.Close()
	for event, err := range s.Prompt(context.Background(), "test explicit host profile") {
		if err != nil || event.Terminal != nil && event.Terminal.Err != nil {
			t.Fatalf("session failed: %v %+v", err, event.Terminal)
		}
	}
	if effects.Load() != 1 {
		t.Fatalf("expected explicit host profile to execute Bash once, got %d", effects.Load())
	}
}

func TestRequiredSandboxCannotReadHostPlatformFiles(t *testing.T) {
	worker, image := os.Getenv("XBAI_HOST_SANDBOX_WORKER"), os.Getenv("XBAI_HOST_SANDBOX_IMAGE")
	if worker == "" || image == "" {
		t.Skip("set worker and prebuilt image to test real isolation")
	}
	root := t.TempDir()
	workspace := filepath.Join(root, "task")
	if err := os.MkdirAll(filepath.Join(root, "server"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(workspace, 0755); err != nil {
		t.Fatal(err)
	}
	sentinel := "private-platform-fixture-never-visible"
	for _, file := range []string{"config.json", filepath.Join("server", "engine.go")} {
		if err := os.WriteFile(filepath.Join(root, file), []byte(sentinel), 0600); err != nil {
			t.Fatal(err)
		}
	}
	paths := []string{filepath.Join(root, "config.json"), filepath.Join(root, "server", "engine.go"), "../config.json", "../server/engine.go"}
	for _, name := range append([]string(nil), paths[:2]...) {
		if len(name) > 2 && name[1] == ':' {
			paths = append(paths, "/mnt/"+strings.ToLower(name[:1])+"/"+strings.ReplaceAll(name[3:], `\`, "/"))
		}
	}
	encoded, _ := json.Marshal(paths)
	code := "from pathlib import Path\nfor p in " + string(encoded) + ":\n try:\n  Path(p).read_bytes()\n except OSError:\n  continue\n raise RuntimeError('host file accessible')\nPath('artifact.txt').write_text('artifact-ok')\nprint('isolated-file-boundary-ok')"
	args, _ := json.Marshal(map[string]string{"command": "python3 -c '" + strings.ReplaceAll(code, "'", "'\\''") + "'"})
	cfg := session.DefaultRuntimeOptions()
	cfg.Subagents = false
	cfg.Sandbox.Backend = "wsl-docker"
	if backend := os.Getenv("XBAI_HOST_SANDBOX_BACKEND"); backend != "" {
		cfg.Sandbox.Backend = backend
	}
	cfg.Sandbox.Worker, cfg.Sandbox.Image = worker, image
	calls := 0
	p := provider{call: func(r llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
		calls++
		if calls == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "script-read-attempt", Name: "Bash", Input: args}}), "tool_use", llm.TokenUsage{}, nil
		}
		history, _ := json.Marshal(r.Messages)
		if strings.Contains(string(history), sentinel) || !strings.Contains(string(history), "isolated-file-boundary-ok") {
			t.Error("isolated script failed the host file boundary")
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")}), "end_turn", llm.TokenUsage{}, nil
	}}
	s := session.NewSession(session.Options{Provider: p, Runtime: &cfg, RequireShellSandbox: true, Tools: tool.DefaultTools(), PermissionMode: permission.ModeTrusted, WorkingDir: workspace, NonStreaming: true, MaxTurns: 3, DisableBackgroundTasks: true})
	defer s.Close()
	for event, err := range s.Prompt(context.Background(), "verify local isolation only") {
		if err != nil || event.Terminal != nil && event.Terminal.Err != nil {
			t.Fatalf("session failed: %v %+v", err, event.Terminal)
		}
	}
	artifact, err := os.ReadFile(filepath.Join(workspace, "artifact.txt"))
	if err != nil || string(artifact) != "artifact-ok" {
		t.Fatalf("authorized task artifact failed: %v", err)
	}
}
