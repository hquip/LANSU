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
	"sync"
	"sync/atomic"
	"testing"
)

type governanceHookFixtureKey struct{}

func governanceHookConfig(t *testing.T, endpoint string) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, entry := range os.Environ() {
		name := strings.SplitN(entry, "=", 2)[0]
		if strings.HasPrefix(name, "AGENT_") {
			t.Setenv(name, "")
		}
	}
	config := filepath.Join(home, "config.yaml")
	body := fmt.Sprintf("llm:\n  enabled: true\n  provider: openai\n  model: fixture\n  base_url: %s\n  stream: false\nruntime:\n  data_dir: %s\n  self_review: false\n  subagents: false\n", endpoint, filepath.ToSlash(filepath.Join(home, "data")))
	if err := os.WriteFile(config, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return config
}
func governanceHookServer(t *testing.T, names []string, observe func(map[string]any)) *httptest.Server {
	t.Helper()
	var requests atomic.Int32
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request map[string]any
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		if observe != nil {
			observe(request)
		}
		message := map[string]any{"role": "assistant", "content": "fixture complete"}
		if requests.Add(1) == 1 {
			calls := []any{}
			for index, name := range names {
				calls = append(calls, map[string]any{"id": fmt.Sprintf("c%d", index), "type": "function", "function": map[string]any{"name": name, "arguments": "{}"}})
			}
			message = map[string]any{"role": "assistant", "content": "", "tool_calls": calls}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"choices": []any{map[string]any{"message": message, "finish_reason": "stop"}}})
	}))
}
func TestGovernanceHooksPrepareBeforeApprovalAndCarryFinalEditedArgsContext(t *testing.T) {
	var mu sync.Mutex
	order := []string{}
	record := func(value string) { mu.Lock(); order = append(order, value); mu.Unlock() }
	var calls atomic.Int32
	server := governanceHookServer(t, []string{"fixture_read", "fixture_write"}, func(request map[string]any) {
		tools, _ := request["tools"].([]any)
		for _, item := range tools {
			tool := item.(map[string]any)["function"].(map[string]any)
			if !strings.HasPrefix(tool["description"].(string), "host-visible:") {
				t.Error("provider did not receive transformed description")
			}
		}
	})
	defer server.Close()
	cfg := governanceHookConfig(t, server.URL)
	tools := []HostTool{}
	for _, name := range []string{"fixture_read", "fixture_write"} {
		name := name
		tools = append(tools, HostTool{Name: name, Description: "original", Write: name == "fixture_write", Schema: map[string]any{"type": "object", "properties": map[string]any{"value": map[string]any{"type": "string"}}, "required": []string{"value"}, "additionalProperties": false}, Call: func(ctx context.Context, raw string) (string, error) {
			record("call:" + name)
			if ctx.Value(governanceHookFixtureKey{}) != name+":"+raw {
				t.Error("post-approval checked context missing")
			}
			if name == "fixture_write" && !strings.Contains(raw, "human-edited") {
				t.Error("edited arguments lost")
			}
			calls.Add(1)
			return "observed", nil
		}})
	}
	var out, diag bytes.Buffer
	err := Run(context.Background(), Params{Task: "local hook integration fixture", Config: cfg, Workspace: filepath.Dir(cfg), Profile: "minimal", Approval: "auto", NoSkills: true, NoSubagents: true, AllowedTools: []string{"fixture_read", "fixture_write"}, Tools: tools,
		PrepareToolArguments: func(_ context.Context, name, raw string) (string, error) {
			record("prepare:" + name)
			return `{"value":"host-default"}`, nil
		},
		Approve: func(_ context.Context, request ApprovalRequest) (ApprovalDecision, error) {
			record("approve:" + request.Tool)
			if !strings.Contains(request.Args, "host-default") {
				t.Error("approval did not see merged defaults")
			}
			if request.Tool == "fixture_write" {
				edited := `{"value":"human-edited"}`
				return ApprovalDecision{Allowed: true, Arguments: &edited}, nil
			}
			return ApprovalDecision{Allowed: true}, nil
		},
		BeforeTool: func(ctx context.Context, name, raw string) (context.Context, error) {
			record("before:" + name)
			return context.WithValue(ctx, governanceHookFixtureKey{}, name+":"+raw), nil
		},
		ToolSpecTransform: func(spec ModelToolSpec) ModelToolSpec {
			spec.Description = "host-visible:" + spec.Description
			return spec
		},
	}, &out, &diag)
	if err != nil {
		t.Fatal(err, diag.String())
	}
	expected := []string{"prepare:fixture_read", "approve:fixture_read", "before:fixture_read", "call:fixture_read", "prepare:fixture_write", "approve:fixture_write", "before:fixture_write", "call:fixture_write"}
	if fmt.Sprint(order) != fmt.Sprint(expected) || calls.Load() != 2 {
		t.Fatal(order, calls.Load())
	}
	if tools[0].Description != "original" {
		t.Fatal("visible spec transform altered actual tool definition")
	}
}
func TestGovernanceHooksEditedRemovedDefaultIsValidatedWithoutReinsertion(t *testing.T) {
	server := governanceHookServer(t, []string{"fixture_read"}, nil)
	defer server.Close()
	cfg := governanceHookConfig(t, server.URL)
	var prepared, before, calls atomic.Int32
	var out, diag bytes.Buffer
	err := Run(context.Background(), Params{Task: "validate final approval arguments", Config: cfg, Workspace: filepath.Dir(cfg), Profile: "minimal", Approval: "auto", NoSkills: true, NoSubagents: true, AllowedTools: []string{"fixture_read"}, Tools: []HostTool{{Name: "fixture_read", Schema: map[string]any{"type": "object"}, Call: func(context.Context, string) (string, error) { calls.Add(1); return "unexpected", nil }}}, PrepareToolArguments: func(context.Context, string, string) (string, error) {
		prepared.Add(1)
		return `{"value":"default"}`, nil
	}, Approve: func(context.Context, ApprovalRequest) (ApprovalDecision, error) {
		edited := "{}"
		return ApprovalDecision{Allowed: true, Arguments: &edited}, nil
	}, BeforeTool: func(ctx context.Context, _, raw string) (context.Context, error) {
		before.Add(1)
		if raw != "{}" {
			t.Fatal("removed default reinserted after approval")
		}
		return ctx, fmt.Errorf("missing required value")
	}}, &out, &diag)
	if err != nil {
		t.Fatal(err, diag.String())
	}
	if prepared.Load() != 1 || before.Load() != 1 || calls.Load() != 0 || !strings.Contains(out.String(), "missing required value") {
		t.Fatal(prepared.Load(), before.Load(), calls.Load(), out.String())
	}
}
func TestGovernanceHooksCannotOverrideReadonlyPolicyAndNilHooksPreserveBehavior(t *testing.T) {
	for _, hooked := range []bool{false, true} {
		t.Run(fmt.Sprint("hooks=", hooked), func(t *testing.T) {
			server := governanceHookServer(t, []string{"fixture_write"}, nil)
			defer server.Close()
			cfg := governanceHookConfig(t, server.URL)
			var calls, approve, before atomic.Int32
			params := Params{Task: "readonly policy fixture", Config: cfg, Workspace: filepath.Dir(cfg), Profile: "minimal", Approval: "readonly", NoSkills: true, NoSubagents: true, AllowedTools: []string{"fixture_write"}, Tools: []HostTool{{Name: "fixture_write", Write: true, Schema: map[string]any{"type": "object"}, Call: func(context.Context, string) (string, error) { calls.Add(1); return "unexpected", nil }}}, Approve: func(context.Context, ApprovalRequest) (ApprovalDecision, error) {
				approve.Add(1)
				return ApprovalDecision{Allowed: true}, nil
			}}
			if hooked {
				params.PrepareToolArguments = func(_ context.Context, _, raw string) (string, error) { return raw, nil }
				params.BeforeTool = func(ctx context.Context, _, _ string) (context.Context, error) { before.Add(1); return ctx, nil }
			}
			var out, diag bytes.Buffer
			if err := Run(context.Background(), params, &out, &diag); err != nil {
				t.Fatal(err, diag.String())
			}
			if calls.Load() != 0 || approve.Load() != 0 || before.Load() != 0 || !strings.Contains(out.String(), "blocked") {
				t.Fatal("readonly base policy bypassed", calls.Load(), approve.Load(), before.Load(), out.String())
			}
		})
	}
}
