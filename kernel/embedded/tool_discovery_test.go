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

func TestHostDocumentDiscoveryRefreshesRealProviderSchemaAndRejectsHiddenBatch(t *testing.T) {
	workspace := t.TempDir()
	t.Setenv("HOME", workspace)
	t.Setenv("USERPROFILE", workspace)
	for _, entry := range os.Environ() {
		name := strings.SplitN(entry, "=", 2)[0]
		if strings.HasPrefix(name, "AGENT_") {
			t.Setenv(name, "")
		}
	}
	var loaded atomic.Bool
	var rounds, searchCalls, readCalls, writeCalls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var input struct {
			Tools []struct{ Function struct{ Name string } }
		}
		if err := json.NewDecoder(r.Body).Decode(&input); err != nil {
			t.Error(err)
		}
		names := map[string]bool{}
		for _, tool := range input.Tools {
			names[tool.Function.Name] = true
		}
		round := rounds.Add(1)
		if names["read_project_fact"] != (round >= 3) || !names["search_task_tools"] || !names["existing_write"] || names["unregistered_network"] {
			t.Errorf("round %d has wrong actual provider schemas: %v", round, names)
		}
		message := map[string]any{"role": "assistant", "content": "fixture complete"}
		call := func(id, name string) map[string]any {
			return map[string]any{"id": id, "type": "function", "function": map[string]any{"name": name, "arguments": "{}"}}
		}
		switch round {
		case 1:
			// The entire batch must be rejected, including its first allowed
			// discovery call, because the document was hidden in this request.
			message = map[string]any{"role": "assistant", "tool_calls": []any{call("premature-search", "search_task_tools"), call("hidden", "read_project_fact")}}
		case 2:
			message = map[string]any{"role": "assistant", "tool_calls": []any{call("search", "search_task_tools")}}
		case 3:
			message = map[string]any{"role": "assistant", "tool_calls": []any{call("read", "read_project_fact"), call("write", "existing_write")}}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": message}}})
	}))
	defer server.Close()
	configPath := filepath.Join(workspace, "config.yaml")
	configBody := fmt.Sprintf("llm:\n  enabled: true\n  provider: openai\n  wire_api: chat_completions\n  model: fixture\n  base_url: %s\n  stream: false\nruntime:\n  data_dir: %s\n  self_review: false\n", server.URL, filepath.ToSlash(filepath.Join(workspace, "data")))
	if err := os.WriteFile(configPath, []byte(configBody), 0600); err != nil {
		t.Fatal(err)
	}
	var output, diagnostics bytes.Buffer
	err := Run(context.Background(), Params{
		Task: "local document discovery fixture", Workspace: workspace, Config: configPath, Profile: "minimal", Approval: "readonly", MaxSteps: 5, NoSkills: true, NoSubagents: true, DisableConfiguredMCP: true,
		AllowedTools: []string{"search_task_tools", "read_project_fact", "existing_write"},
		VisibleToolNames: func(context.Context) ([]string, error) {
			names := []string{"search_task_tools", "existing_write", "unregistered_network"}
			if loaded.Load() {
				names = append(names, "read_project_fact")
			}
			return names, nil
		},
		Tools: []HostTool{
			{Name: "search_task_tools", Effects: []string{"read"}, Schema: map[string]any{"type": "object"}, Call: func(context.Context, string) (string, error) {
				searchCalls.Add(1)
				loaded.Store(true)
				return `{"name":"read_project_fact","inputSchema":{"type":"object"}}`, nil
			}},
			{Name: "read_project_fact", Effects: []string{"read"}, Schema: map[string]any{"type": "object"}, Call: func(context.Context, string) (string, error) { readCalls.Add(1); return "existing local fact", nil }},
			{Name: "existing_write", Write: true, Effects: []string{"write"}, Schema: map[string]any{"type": "object"}, Call: func(context.Context, string) (string, error) { writeCalls.Add(1); return "changed", nil }},
		},
	}, &output, &diagnostics)
	if err != nil {
		t.Fatal(err, diagnostics.String())
	}
	if rounds.Load() != 4 || searchCalls.Load() != 1 || readCalls.Load() != 1 || writeCalls.Load() != 0 {
		t.Fatalf("unexpected effects: rounds=%d searches=%d reads=%d writes=%d", rounds.Load(), searchCalls.Load(), readCalls.Load(), writeCalls.Load())
	}
	if !strings.Contains(output.String(), "was not visible in this model request") || !strings.Contains(output.String(), "readonly mode") {
		t.Fatal("missing execution denials", output.String())
	}
}
