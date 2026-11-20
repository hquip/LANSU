package agentcore

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"xbai/llm"
	models "xbai/scope"
)

func TestDebugStoreDiagnoseBuildsStepContext(t *testing.T) {
	root := t.TempDir()
	threadID := "debug-thread"
	store := NewDebugStore(root)
	tools := []llm.ToolSpec{{
		Name:        "workspace_read_file",
		Description: "Read a file",
		Parameters:  map[string]any{"type": "object"},
	}}
	if err := store.Start(threadID, "task-a", "fix bug", "system prompt text", models.Scope{ActiveAllowed: true}, tools); err != nil {
		t.Fatalf("start debug: %v", err)
	}
	if err := store.AppendModelCall(threadID, DebugModelCall{
		StepNo:       4,
		Attempt:      1,
		MessageCount: 3,
		ToolCount:    1,
		Model:        "test-model",
		Content:      "I need to inspect the file.",
		ToolCalls:    []DebugToolCall{{ID: "call-1", Name: "workspace_read_file", Arguments: `{"path":"main.go"}`}},
	}); err != nil {
		t.Fatalf("append model call: %v", err)
	}
	if err := store.Append(threadID, Event{ThreadID: threadID, Type: EventToolCall, StepNo: 4, Tool: "workspace_read_file", Args: map[string]any{"path": "main.go"}}); err != nil {
		t.Fatalf("append tool call: %v", err)
	}
	if err := store.Append(threadID, Event{ThreadID: threadID, Type: EventToolResult, StepNo: 4, Tool: "workspace_read_file", Text: "package main", Files: []string{"main.go"}}); err != nil {
		t.Fatalf("append tool result: %v", err)
	}

	out, err := store.Diagnose(threadID, DebugDiagnoseOptions{StepNo: 4, Tool: "workspace_read_file", IncludePrompt: true})
	if err != nil {
		t.Fatalf("diagnose: %v", err)
	}
	if out["system_prompt"] != "system prompt text" {
		t.Fatalf("expected prompt in diagnosis: %#v", out)
	}
	if !strings.Contains(out["summary"].(string), "test-model") {
		t.Fatalf("expected model summary: %#v", out["summary"])
	}
	if schema, ok := out["tool_schema"].(*llm.ToolSpec); !ok || schema.Name != "workspace_read_file" {
		t.Fatalf("expected matching schema: %#v", out["tool_schema"])
	}
	if result, ok := out["tool_result_event"].(*DebugOutput); !ok || result.Text != "package main" {
		t.Fatalf("expected tool result: %#v", out["tool_result_event"])
	}
	evidence, ok := out["evidence"].([]string)
	if !ok || len(evidence) != 1 || evidence[0] != "main.go" {
		t.Fatalf("expected evidence file: %#v", out["evidence"])
	}
}

func TestThreadAndDebugStoresRedactInitialAndNestedSecrets(t *testing.T) {
	root := t.TempDir()
	threadID := "redacted-initial-state"
	threadStore := NewThreadStore(root)
	if _, err := threadStore.EnsureThread(threadID, "", "audit api_key=goal-secret sk-proj-abcdefghijk123", ""); err != nil {
		t.Fatal(err)
	}
	if err := threadStore.AppendMessage(threadID, Message{Role: "user", Content: "token=message-secret"}); err != nil {
		t.Fatal(err)
	}
	if err := threadStore.FinishThread(threadID, "finished", "password=final-secret"); err != nil {
		t.Fatal(err)
	}

	debugStore := NewDebugStore(root)
	secretTools := []llm.ToolSpec{{Name: "external", Description: "api_key=schema-description-secret", Parameters: map[string]any{"default": "sk-proj-schemaDefault123", "examples": []any{"token=schema-example-secret"}}}}
	if err := debugStore.Start(threadID, "", "api_key=debug-goal-secret", "Authorization: Bearer prompt-secret", models.Scope{}, secretTools); err != nil {
		t.Fatal(err)
	}
	if err := debugStore.AppendModelCall(threadID, DebugModelCall{
		StepNo: 1, Content: "ghp_abcdefghijk12345", Error: "password=model-error-secret",
		InputMessages: []DebugMessage{{Role: "user", Content: "token=input-secret", ToolCalls: []DebugToolCall{{Name: "x", Arguments: `{"api_key":"argument-secret"}`}}}},
		ToolCalls:     []DebugToolCall{{Name: "x", Arguments: `{"password":"call-secret"}`}},
		Tools:         secretTools,
		Usage:         map[string]any{"nested": map[string]any{"access_token": "usage-secret"}},
	}); err != nil {
		t.Fatal(err)
	}
	if err := debugStore.Append(threadID, Event{Type: EventToolResult, Text: "secret=event-secret", Args: map[string]any{"token": "event-arg-secret"}}); err != nil {
		t.Fatal(err)
	}

	for _, path := range []string{
		filepath.Join(root, "threads", threadID+".json"),
		filepath.Join(root, "debug", threadID+".json"),
	} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		for _, secret := range []string{"goal-secret", "sk-proj-abcdefghijk123", "message-secret", "final-secret", "debug-goal-secret", "prompt-secret", "ghp_abcdefghijk12345", "model-error-secret", "input-secret", "argument-secret", "call-secret", "usage-secret", "event-secret", "event-arg-secret", "schema-description-secret", "sk-proj-schemaDefault123", "schema-example-secret"} {
			if strings.Contains(string(body), secret) {
				t.Fatalf("persistent store %s leaked %q: %s", path, secret, body)
			}
		}
	}
}

func TestDebugDiagnoseUsesPerModelCallToolSchema(t *testing.T) {
	root := t.TempDir()
	threadID := "debug-hot-tool"
	store := NewDebugStore(root)
	if err := store.Start(threadID, "task-a", "use hot tool", "prompt", models.Scope{}, []llm.ToolSpec{{Name: "startup_tool"}}); err != nil {
		t.Fatalf("start debug: %v", err)
	}
	hotSchema := llm.ToolSpec{
		Name:        "hot_mcp_tool",
		Description: "runtime registered MCP tool",
		Parameters:  map[string]any{"type": "object", "properties": map[string]any{"url": map[string]any{"type": "string"}}},
	}
	if err := store.AppendModelCall(threadID, DebugModelCall{
		StepNo:    3,
		Attempt:   1,
		ToolCount: 2,
		Tools:     []llm.ToolSpec{{Name: "startup_tool"}, hotSchema},
		ToolCalls: []DebugToolCall{{ID: "call-hot", Name: "hot_mcp_tool", Arguments: `{"url":"https://example.test"}`}},
	}); err != nil {
		t.Fatalf("append model call: %v", err)
	}
	if err := store.Append(threadID, Event{ThreadID: threadID, Type: EventToolCall, StepNo: 3, Tool: "hot_mcp_tool", Args: map[string]any{"url": "https://example.test"}}); err != nil {
		t.Fatalf("append tool call: %v", err)
	}

	out, err := store.Diagnose(threadID, DebugDiagnoseOptions{StepNo: 3, Tool: "hot_mcp_tool"})
	if err != nil {
		t.Fatalf("diagnose: %v", err)
	}
	schema, ok := out["tool_schema"].(*llm.ToolSpec)
	if !ok || schema.Name != "hot_mcp_tool" || schema.Description != "runtime registered MCP tool" {
		t.Fatalf("expected per-model-call hot schema, got %#v", out["tool_schema"])
	}
	modelCall, ok := out["model_call"].(*DebugModelCall)
	if !ok || len(modelCall.Tools) != 2 {
		t.Fatalf("expected model call tool snapshot, got %#v", out["model_call"])
	}
}

func TestDebugReadToolDiagnoseAction(t *testing.T) {
	root := t.TempDir()
	threadID := "debug-tool-thread"
	store := NewDebugStore(root)
	if err := store.Start(threadID, "task-a", "goal", "prompt", models.Scope{}, []llm.ToolSpec{{Name: "fake_tool"}}); err != nil {
		t.Fatalf("start debug: %v", err)
	}
	if err := store.Append(threadID, Event{ThreadID: threadID, Type: EventToolCall, StepNo: 2, Tool: "fake_tool", Args: map[string]any{"x": "1"}}); err != nil {
		t.Fatalf("append call: %v", err)
	}
	if err := store.Append(threadID, Event{ThreadID: threadID, Type: EventToolResult, StepNo: 2, Tool: "fake_tool", Text: "ok"}); err != nil {
		t.Fatalf("append result: %v", err)
	}
	tool := &DebugReadTool{runtimeTool: runtimeTool{Root: root, CurrentThreadID: threadID}}
	raw, err := tool.Call(context.Background(), `{"action":"diagnose","step_no":2}`, models.Scope{})
	if err != nil {
		t.Fatalf("debug read diagnose: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(raw), &got); err != nil {
		t.Fatalf("decode diagnosis: %v\n%s", err, raw)
	}
	if got["tool"] != "fake_tool" || !strings.Contains(got["summary"].(string), "tool_result") {
		t.Fatalf("unexpected diagnosis: %#v", got)
	}
}
