package embedded

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestHostRoleAllowlistActuallyRestrictsModelAndToolExecution(t *testing.T) {
	for _, allowMissing := range []bool{false, true} {
		t.Run(fmt.Sprintf("derived_%v", allowMissing), func(t *testing.T) {
			home := t.TempDir()
			t.Setenv("HOME", home)
			t.Setenv("USERPROFILE", home)
			for _, entry := range os.Environ() {
				name := strings.SplitN(entry, "=", 2)[0]
				if strings.HasPrefix(name, "AGENT_") {
					t.Setenv(name, "")
				}
			}
			var rounds, allowedCalls, deniedCalls atomic.Int32
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var input struct {
					Messages []struct{ Role, Content string }
					Tools    []struct{ Function struct{ Name string } }
				}
				if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
					t.Error(err)
				}
				roleSeen := false
				for _, message := range input.Messages {
					if message.Role == "system" && strings.Contains(message.Content, "fixture-role-proof") {
						roleSeen = true
					}
				}
				if !roleSeen {
					t.Error("preset role absent from actual system message")
				}
				if len(input.Tools) != 1 || input.Tools[0].Function.Name != "allowed_read" {
					t.Errorf("actual exposed tools %+v", input.Tools)
				}
				message := map[string]any{"role": "assistant", "content": "fixture complete"}
				switch rounds.Add(1) {
				case 1:
					message = map[string]any{"role": "assistant", "content": "", "tool_calls": []any{map[string]any{"id": "denied", "type": "function", "function": map[string]any{"name": "denied_read", "arguments": "{}"}}}}
				case 2:
					message = map[string]any{"role": "assistant", "content": "", "tool_calls": []any{map[string]any{"id": "allowed", "type": "function", "function": map[string]any{"name": "allowed_read", "arguments": "{}"}}}}
				}
				_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": message}}})
			}))
			defer server.Close()
			cfg := filepath.Join(home, "config.yaml")
			body := fmt.Sprintf("llm:\n  enabled: true\n  provider: openai\n  wire_api: chat_completions\n  model: fixture\n  base_url: %s\n  stream: false\nruntime:\n  data_dir: %s\n  self_review: false\n", server.URL, filepath.ToSlash(filepath.Join(home, "data")))
			if err := os.WriteFile(cfg, []byte(body), 0600); err != nil {
				t.Fatal(err)
			}
			allowed := []string{"allowed_read"}
			if allowMissing {
				allowed = append(allowed, "task_spawn_missing_in_child")
			}
			var out, diag bytes.Buffer
			err := Run(context.Background(), Params{Task: "host policy fixture", Workspace: home, Config: cfg, Profile: "minimal", Approval: "readonly", MaxSteps: 4, NoSkills: true, NoSubagents: true, SystemPrompt: "fixture-role-proof", AllowedTools: allowed, AllowMissingTools: allowMissing, DisableConfiguredMCP: true, Tools: []HostTool{
				{Name: "allowed_read", Schema: map[string]any{"type": "object"}, Call: func(context.Context, string) (string, error) { allowedCalls.Add(1); return "allowed", nil }},
				{Name: "denied_read", Schema: map[string]any{"type": "object"}, Call: func(context.Context, string) (string, error) { deniedCalls.Add(1); return "denied", nil }},
			}}, &out, &diag)
			if err != nil {
				t.Fatal(err, diag.String())
			}
			if allowedCalls.Load() != 1 || deniedCalls.Load() != 0 {
				t.Fatalf("tool allowlist not enforced: allowed=%d denied=%d", allowedCalls.Load(), deniedCalls.Load())
			}
		})
	}
}

func TestHostUnknownToolRejectedBeforeAnyModelRequest(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, entry := range os.Environ() {
		name := strings.SplitN(entry, "=", 2)[0]
		if strings.HasPrefix(name, "AGENT_") {
			t.Setenv(name, "")
		}
	}
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { calls.Add(1) }))
	defer server.Close()
	path := filepath.Join(home, "config.yaml")
	_ = os.WriteFile(path, []byte(fmt.Sprintf("llm:\n  enabled: true\n  provider: openai\n  model: fixture\n  base_url: %s\n  stream: false\nruntime:\n  self_review: false\n", server.URL)), 0600)
	var out, diag bytes.Buffer
	err := Run(context.Background(), Params{Task: "fixture", Workspace: home, Config: path, Profile: "minimal", Approval: "readonly", AllowedTools: []string{"unknown_fixture_tool"}, NoSkills: true, DisableConfiguredMCP: true}, &out, &diag)
	if err == nil || !strings.Contains(err.Error(), "unknown or unavailable") || calls.Load() != 0 {
		t.Fatalf("unknown tool not rejected before model: %v calls=%d", err, calls.Load())
	}
}
