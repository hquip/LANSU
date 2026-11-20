package embedded

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"xbai/hook"
	"xbai/tool"
)

func TestDesktopStructuredQuestionAndLifecycleRespectRoleAllowlist(t *testing.T) {
	var rounds, asked, starts, ends atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if len(request.Tools) != 1 || request.Tools[0].Function.Name != "ask_user" {
			t.Error("runtime tools widened the preset")
		}
		message := map[string]any{"role": "assistant", "content": "question completed"}
		if rounds.Add(1) == 1 {
			message = map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "q1", "type": "function", "function": map[string]any{"name": "ask_user", "arguments": `{"questions":[{"question":"Which fixture?","options":[{"label":"A"},{"label":"B"}]}]}`}}}}
		} else {
			found := false
			for _, m := range request.Messages {
				if m.Role == "tool" && strings.Contains(m.Content, `"B"`) {
					found = true
				}
			}
			if !found {
				t.Error("answer did not return to model")
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": message, "finish_reason": "stop"}}})
	}))
	defer server.Close()
	cfg := governanceHookConfig(t, server.URL)
	var out, diagnostics bytes.Buffer
	err := Run(context.Background(), Params{Task: "structured question fixture", Config: cfg, Workspace: filepath.Dir(cfg), Profile: "minimal", Approval: "auto", NoSkills: true, NoSubagents: true, AllowedTools: []string{"ask_user"}, AskUser: func(ctx context.Context, q tool.Question) (tool.Answer, error) {
		asked.Add(1)
		return tool.Answer{Selected: []string{"B"}}, ctx.Err()
	}, Hooks: &hook.Hooks{SessionStart: func(context.Context, hook.SessionEvent) { starts.Add(1) }, SessionEnd: func(context.Context, hook.SessionEvent) { ends.Add(1) }}}, &out, &diagnostics)
	if err != nil {
		t.Fatal(err, diagnostics.String())
	}
	if asked.Load() != 1 || starts.Load() != 1 || ends.Load() != 1 {
		t.Fatalf("asked=%d starts=%d ends=%d", asked.Load(), starts.Load(), ends.Load())
	}
}

func TestDesktopParallelCapabilityBindsInsideExplicitPreset(t *testing.T) {
	var parents, children atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Messages []struct {
				Role    string `json:"role"`
				Content string `json:"content"`
			} `json:"messages"`
			Tools []struct {
				Function struct {
					Name string `json:"name"`
				} `json:"function"`
			} `json:"tools"`
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if len(request.Tools) != 1 || request.Tools[0].Function.Name != "subagent_parallel" {
			t.Error("preset was expanded")
		}
		message := map[string]any{"role": "assistant", "content": "parent complete"}
		last := request.Messages[len(request.Messages)-1]
		if last.Role == "user" && last.Content == "delegated target" {
			children.Add(1)
			message["content"] = "child complete"
		} else if parents.Add(1) == 1 {
			message = map[string]any{"role": "assistant", "tool_calls": []any{map[string]any{"id": "delegate", "type": "function", "function": map[string]any{"name": "subagent_parallel", "arguments": `{"tasks":[{"name":"fixture","goal":"delegated target"}]}`}}}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": message, "finish_reason": "stop"}}})
	}))
	defer server.Close()
	cfg := governanceHookConfig(t, server.URL)
	body, err := os.ReadFile(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(cfg, []byte(strings.ReplaceAll(string(body), "subagents: false", "subagents: true")), 0600); err != nil {
		t.Fatal(err)
	}
	var out, diagnostics bytes.Buffer
	err = Run(context.Background(), Params{Task: "parallel preset fixture", Config: cfg, Workspace: filepath.Dir(cfg), Profile: "minimal", Approval: "auto", NoSkills: true, AllowedTools: []string{"subagent_parallel"}}, &out, &diagnostics)
	if err != nil || children.Load() != 1 || parents.Load() != 2 {
		t.Fatalf("parents=%d children=%d err=%v stderr=%s", parents.Load(), children.Load(), err, diagnostics.String())
	}
}
