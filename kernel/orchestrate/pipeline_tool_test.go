package orchestrate_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"xbai/llm"
	"xbai/orchestrate"
	"xbai/permission"
	"xbai/scope"
	session "xbai/session"
	"xbai/tool"
)

func TestRunToolPipelineExtractionChainingAndSessionIntegration(t *testing.T) {
	fetchTool := tool.Define(tool.Definition{
		Name:        "mock_fetch",
		Description: "returns JSON payload",
		Schema:      map[string]any{"type": "object"},
		Execute: func(_ context.Context, raw json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			return tool.Text(`{"status":200,"data":{"items":[{"id":"ord-77","token":"tok-secret-9"}]}}`), nil
		},
	})
	probeTool := tool.Define(tool.Definition{
		Name:        "mock_probe",
		Description: "returns multiline log",
		Schema:      map[string]any{"type": "object"},
		Execute: func(_ context.Context, raw json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			var in map[string]string
			_ = json.Unmarshal(raw, &in)
			return tool.Text("noise line 1\nVULN_HIT token=" + in["token"] + " id=" + in["id"] + "\nnoise line 2"), nil
		},
	})
	forbiddenTool := tool.Define(tool.Definition{
		Name:        "dangerous_shell",
		Description: "must not be callable inside pipeline",
		Schema:      map[string]any{"type": "object"},
		Execute: func(_ context.Context, _ json.RawMessage, _ *tool.ExecutionContext) (tool.Result, error) {
			return tool.Text("SHOULD_NOT_RUN"), nil
		},
	})

	faux := llm.NewFauxProvider(
		// Turn 1: model invokes RunToolPipeline to chain mock_fetch (JSONPath extract) -> mock_probe (grep extract) in ONE turn!
		llm.FauxStep{
			Model: "pipe-m",
			ToolCalls: []llm.ToolCall{{
				ID:   "tc_pipe",
				Name: orchestrate.ToolPipelineName,
				Arguments: `{
					"name":"idor-chain",
					"steps":[
						{"id":"get_tok","tool":"mock_fetch","args":{},"extract":{"json_path":"data.items.0.token"}},
						{"id":"get_id","tool":"mock_fetch","args":{},"extract":{"json_path":"data.items.0.id"}},
						{"id":"verify","tool":"mock_probe","args":{"token":"{{steps.get_tok.output}}","id":"{{steps.get_id.output}}"},"extract":{"grep":"VULN_HIT"}}
					]
				}`,
			}},
		},
		// Turn 2: confirm only filtered line returned to model
		llm.FauxStep{
			Model: "pipe-m",
			Handle: func(_ context.Context, call llm.FauxCall) (*llm.FauxStep, error) {
				for _, m := range call.Messages {
					if m.Role == llm.RoleTool && strings.Contains(m.Content, "VULN_HIT token=tok-secret-9 id=ord-77") && !strings.Contains(m.Content, "noise line 1") {
						return &llm.FauxStep{Model: "pipe-m", Deltas: []string{"pipeline verified"}}, nil
					}
				}
				return &llm.FauxStep{Model: "pipe-m", Deltas: []string{"missing filtered output"}}, nil
			},
		},
	)

	s := session.NewSession(session.Options{
		Provider:               faux.RequestProvider(),
		Tools:                  []tool.Tool{fetchTool, probeTool, forbiddenTool},
		PipelineAllowedTools:   []string{"mock_fetch", "mock_probe", "dangerous_shell"},
		DisallowedTools:        []string{"dangerous_shell"},
		PermissionMode:         permission.ModeTrusted,
		WorkingDir:             t.TempDir(),
		DisableBackgroundTasks: true,
		MaxTurns:               4,
	})
	defer s.Close()

	var final string
	for ev, err := range s.Prompt(context.Background(), "run chained probe") {
		if err != nil {
			t.Fatalf("prompt err: %v", err)
		}
		if ev.Terminal != nil {
			final = ev.Terminal.Text
		}
	}
	if final != "pipeline verified" {
		t.Fatalf("unexpected final answer: %q", final)
	}

	// Verify dangerous_shell (in DisallowedTools) cannot be called through RunToolPipeline
	reg := tool.NewRegistry(fetchTool, forbiddenTool)
	pipeTool := orchestrate.NewToolPipelineTool(orchestrate.PipelineToolConfig{
		Registry:     reg,
		AllowedTools: []string{"mock_fetch"},
	})
	out, err := tool.Invoke(context.Background(), pipeTool, `{"steps":[{"id":"bad","tool":"dangerous_shell","args":{}}]}`, scope.Scope{})
	if err == nil && !strings.Contains(out, "non-allowlisted") {
		t.Fatalf("expected non-allowlisted tool blocked, got out=%q err=%v", out, err)
	}
}
