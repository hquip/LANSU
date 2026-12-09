package harness

import (
	"context"
	"encoding/json"
	"strings"
	"sync/atomic"
	"testing"

	"xbai/config"
	"xbai/llm"
	policy "xbai/permission"
	models "xbai/scope"
	"xbai/tool"
)

func TestRunnerPureReadMemoizationDeduplicatesAndInvalidatesOnWrite(t *testing.T) {
	var readCount atomic.Int32
	var pollCount atomic.Int32

	bigPayload := "FILE_CONTENT_HEADER\n" + strings.Repeat("line of code\n", 60)

	reg := NewRegistry()
	reg.Register(tool.Define(tool.Definition{
		Name:       "pure_read",
		Schema:     map[string]any{"type": "object"},
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Execute: func(_ context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			readCount.Add(1)
			return tool.Text(bigPayload), nil
		},
	}))
	reg.Register(tool.Define(tool.Definition{
		Name:   "mutate_file",
		Schema: map[string]any{"type": "object"},
		Execute: func(_ context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			return tool.Text("written"), nil
		},
	}))
	reg.Register(tool.Define(tool.Definition{
		Name:     "wait_poll",
		Schema:   map[string]any{"type": "object"},
		ReadOnly: func(json.RawMessage) bool { return true },
		Execute: func(_ context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			pollCount.Add(1)
			return tool.Text(bigPayload), nil
		},
	}))

	var sawCachedStub bool
	faux := llm.NewFauxProvider(
		// Turn 1: first pure_read (executes) + wait_poll #1 (repeatable, executes)
		llm.FauxStep{
			Model: "memo-m",
			ToolCalls: []llm.ToolCall{
				{ID: "tc_r1", Name: "pure_read", Arguments: `{"file":"a.go"}`},
				{ID: "tc_p1", Name: "wait_poll", Arguments: `{}`},
			},
		},
		// Turn 2: identical pure_read (MUST hit memo!) + identical wait_poll (repeatable -> MUST re-run!)
		llm.FauxStep{
			Model: "memo-m",
			ToolCalls: []llm.ToolCall{
				{ID: "tc_r2", Name: "pure_read", Arguments: `{"file":"a.go"}`},
				{ID: "tc_p2", Name: "wait_poll", Arguments: `{}`},
			},
		},
		// Turn 3: mutate_file bumps write epoch, followed by pure_read (MUST re-execute!)
		llm.FauxStep{
			Model: "memo-m",
			Handle: func(_ context.Context, call llm.FauxCall) (*llm.FauxStep, error) {
				for _, m := range call.Messages {
					if m.Role == llm.RoleTool && m.ToolCallID == "tc_r2" && strings.Contains(m.Content, "[cached: identical read-only call") {
						sawCachedStub = true
					}
				}
				return &llm.FauxStep{
					Model: "memo-m",
					ToolCalls: []llm.ToolCall{
						{ID: "tc_w1", Name: "mutate_file", Arguments: `{}`},
						{ID: "tc_r3", Name: "pure_read", Arguments: `{"file":"a.go"}`},
					},
				}, nil
			},
		},
		// Turn 4: finish
		llm.FauxStep{Model: "memo-m", Deltas: []string{"memo-done"}},
	)

	runner := &Runner{
		Cfg:             config.LLMConfig{Model: "memo-m", MaxContextChars: 100000, Stream: true},
		Provider:        faux,
		Tools:           reg,
		MaxSteps:        6,
		MaxConcurrency:  4,
		LLMRetries:      -1,
		RepeatableTools: []string{"wait_poll"},
		Approver: policy.ApproverFunc(func(context.Context, policy.ApprovalRequest) (policy.Decision, error) {
			return policy.Decision{Allowed: true}, nil
		}),
	}

	final, err := runner.Run(context.Background(), "", "test memo", models.Scope{})
	if err != nil || final != "memo-done" {
		t.Fatalf("final=%q err=%v", final, err)
	}
	if !sawCachedStub {
		t.Fatalf("expected second identical pure_read to return short cached pointer")
	}
	if got := readCount.Load(); got != 2 {
		t.Fatalf("expected pure_read executed twice (turn 1 + turn 3 after write), got %d", got)
	}
	if got := pollCount.Load(); got != 2 {
		t.Fatalf("expected repeatable wait_poll never memoized (2 runs), got %d", got)
	}
}
