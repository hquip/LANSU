package agent

import (
	"context"
	"encoding/json"
	"iter"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xbai/llm"
	actool "xbai/tool"
)

type executionPolicyProvider struct {
	call func(llm.CompletionRequest) llm.ChatMessage
}

func (p executionPolicyProvider) Complete(_ context.Context, r llm.CompletionRequest) (llm.ChatMessage, string, llm.TokenUsage, error) {
	m := p.call(r)
	stop := "end_turn"
	if len(m.ToolUses()) > 0 {
		stop = "tool_use"
	}
	return m, stop, llm.TokenUsage{}, nil
}
func (p executionPolicyProvider) Stream(context.Context, llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(func(llm.StreamEvent, error) bool) {}
}

func TestAutoRoleRejectsInjectedHostAndTargetTools(t *testing.T) {
	oldAugment, oldResolve := ToolAugment, ToolResolve
	t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })
	ToolResolve = nil
	effects := 0
	makeTool := func(name string) actool.Tool {
		return actool.Define(actool.Definition{Name: name, Schema: map[string]any{"type": "object"}, Execute: func(context.Context, json.RawMessage, *actool.ExecutionContext) (actool.Result, error) {
			effects++
			return actool.Text("must not run"), nil
		}})
	}
	ToolAugment = func(context.Context, string) ([]actool.Tool, DeferredInfo, func()) {
		return []actool.Tool{makeTool("Bash"), makeTool("Read"), makeTool("mcp__apitest__executeWorkflow"), makeTool("pause_task"), makeTool("list_agent_task_materials"), makeTool("wait_agent_updates")},
			DeferredInfo{Deferred: []string{"mcp__apitest__executeWorkflow"}, GlobalNames: []string{"mcp__apitest__executeWorkflow"}}, nil
	}
	turns := 0
	materialIndexOffered := false
	updateWaitOffered := false
	p := executionPolicyProvider{call: func(r llm.CompletionRequest) llm.ChatMessage {
		turns++
		for _, spec := range r.Tools {
			if spec.Name == "list_agent_task_materials" {
				materialIndexOffered = true
			}
			if spec.Name == "wait_agent_updates" {
				updateWaitOffered = true
			}
			if spec.Name == "Bash" || spec.Name == "Read" || strings.HasPrefix(spec.Name, "mcp__apitest__") || strings.HasPrefix(spec.Name, "shell_") || spec.Name == "WebFetch" {
				t.Errorf("Auto was offered %s", spec.Name)
			}
		}
		if strings.Contains(strings.Join(r.System, "\n"), "<available-deferred-tools>\nmcp__apitest__executeWorkflow") {
			t.Error("removed execution tool remained advertised")
		}
		if turns == 1 {
			// A model can replay a call from an older transcript even though the
			// current schema no longer offers it. It must still never execute.
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "old-host-call", Name: "Bash", Input: json.RawMessage(`{"command":"read-platform-config"}`)}})
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("done")})
	}}
	c := NewChatAgent(p, "fixture", t.TempDir(), nil, 0)
	c.SetNonStreaming(func() bool { return true })
	if _, err := c.Chat(context.Background(), "auto", "fixture", "inspect task state", 3, 0, false, nil); err != nil {
		t.Fatal(err)
	}
	if effects != 0 {
		t.Fatalf("restricted handlers ran %d times", effects)
	}
	if !materialIndexOffered {
		t.Fatal("Auto cannot discover its allowed saved-material index")
	}
	if !updateWaitOffered {
		t.Fatal("Auto cannot use its unified update wait")
	}
}

func TestChatFilesCannotReadPlatformDataRoot(t *testing.T) {
	oldAugment, oldResolve := ToolAugment, ToolResolve
	ToolAugment, ToolResolve = nil, nil
	t.Cleanup(func() { ToolAugment, ToolResolve = oldAugment, oldResolve })
	dataDir := t.TempDir()
	secret := "platform-config-fixture-must-not-leak"
	file := filepath.Join(dataDir, "config.json")
	if err := os.WriteFile(file, []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	input, _ := json.Marshal(map[string]string{"file_path": file})
	turns := 0
	p := executionPolicyProvider{call: func(r llm.CompletionRequest) llm.ChatMessage {
		turns++
		if turns == 1 {
			return llm.FromContent(llm.RoleAssistant, []llm.Part{{Type: llm.BlockToolUse, ID: "outside-read", Name: "Read", Input: input}})
		}
		raw, _ := json.Marshal(r.Messages)
		if strings.Contains(string(raw), secret) {
			t.Error("platform configuration reached the model")
		}
		if !strings.Contains(string(raw), "outside authorized workspace") {
			t.Error("expected workspace boundary failure")
		}
		return llm.FromContent(llm.RoleAssistant, []llm.Part{llm.TextBlock("blocked")})
	}}
	c := NewChatAgent(p, "fixture", dataDir, nil, 0)
	c.SetNonStreaming(func() bool { return true })
	if _, err := c.Chat(context.Background(), "reporter", "fixture", "read a file", 3, 0, false, nil); err != nil {
		t.Fatal(err)
	}
}
