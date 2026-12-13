package orchestrate

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"

	"xbai/scope"
	"xbai/tool"
)

const ToolPipelineName = "RunToolPipeline"

// PipelineToolConfig exposes ScriptRunner as a single model-callable tool
// (`RunToolPipeline`) that executes a multi-step allowlisted sequence of tools
// and returns only filtered step outputs instead of flooding context.
type PipelineToolConfig struct {
	// Registry supplies the underlying tool implementations to invoke.
	Registry *tool.Registry
	// AllowedTools is the strict fail-closed allowlist of tool names callable
	// inside a pipeline script (e.g. Read, Grep, Glob, traffic_get, batch_probe).
	// RunToolPipeline itself is always excluded to prevent recursion.
	AllowedTools   []string
	MaxSteps       int
	MaxOutputBytes int
	DefaultTimeout time.Duration
	Scope          scope.Scope
	// BeforeStep, when set, runs host/session policy and PreToolUse checks on
	// every inner tool step (preventing scope, asset-gate, or intercept bypass).
	BeforeStep func(ctx context.Context, toolName string, args json.RawMessage) (json.RawMessage, error)
}

type pipelineTool struct {
	tool.Tool
	mu         *sync.RWMutex
	reg        **tool.Registry
	beforeStep *func(context.Context, string, json.RawMessage) (json.RawMessage, error)
}

func (p *pipelineTool) BindToolRegistry(reg *tool.Registry, beforeStep func(context.Context, string, json.RawMessage) (json.RawMessage, error)) {
	p.mu.Lock()
	*p.reg = reg
	*p.beforeStep = beforeStep
	p.mu.Unlock()
}

func (p *pipelineTool) Unwrap() tool.Tool { return p.Tool }

// NewToolPipelineTool builds a tool.Tool named RunToolPipeline backed by
// ScriptRunner. Any tool not explicitly in cfg.AllowedTools is rejected
// fail-closed before any step executes.
func NewToolPipelineTool(cfg PipelineToolConfig) tool.Tool {
	var mu sync.RWMutex
	curReg := cfg.Registry
	curBefore := cfg.BeforeStep
	allowedSet := make(map[string]struct{}, len(cfg.AllowedTools))
	var allowedList []string
	for _, name := range cfg.AllowedTools {
		name = strings.TrimSpace(name)
		if name == "" || name == ToolPipelineName {
			continue
		}
		if _, dup := allowedSet[name]; !dup {
			allowedSet[name] = struct{}{}
			allowedList = append(allowedList, name)
		}
	}
	sort.Strings(allowedList)

	maxSteps := cfg.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 12
	}
	maxOut := cfg.MaxOutputBytes
	if maxOut <= 0 {
		maxOut = 32 << 10
	}
	timeout := cfg.DefaultTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}

	desc := fmt.Sprintf(
		"Execute a multi-step allowlisted tool pipeline in one turn and return only extracted/filtered results (reduces model round-trips and raw output noise). Allowed tools: %s.",
		strings.Join(allowedList, ", "),
	)
	if len(allowedList) == 0 {
		desc = "Execute a multi-step allowlisted tool pipeline (no tools currently allowlisted)."
	}

	base := tool.Define(tool.Definition{
		Name:        ToolPipelineName,
		Description: desc,
		Schema: map[string]any{
			"type":     "object",
			"required": []string{"steps"},
			"properties": map[string]any{
				"name": map[string]any{"type": "string", "description": "optional pipeline label"},
				"vars": map[string]any{
					"type":                 "object",
					"additionalProperties": map[string]any{"type": "string"},
					"description":          "reusable string variables referenced via {{vars.<key>}}",
				},
				"steps": map[string]any{
					"type":        "array",
					"description": "ordered steps executed sequentially; later steps may reference {{steps.<id>.output}}",
					"items": map[string]any{
						"type":     "object",
						"required": []string{"id", "tool"},
						"properties": map[string]any{
							"id":                map[string]any{"type": "string"},
							"tool":              map[string]any{"type": "string"},
							"args":              map[string]any{"type": "object"},
							"when":              map[string]any{"type": "string", "description": "optional guard: always | on_success | on_error | if_not_empty:<step> | if_contains:<step>:<substr>"},
							"continue_on_error": map[string]any{"type": "boolean"},
							"timeout_seconds":   map[string]any{"type": "integer"},
							"extract": map[string]any{
								"type":        "object",
								"description": "optional lightweight filter to shrink step output before chaining/returning",
								"properties": map[string]any{
									"json_path": map[string]any{"type": "string", "description": "dot/index path into JSON output (e.g. data.items.0.id)"},
									"regex":     map[string]any{"type": "string", "description": "RE2 regex; returns matching lines or capture groups"},
									"grep":      map[string]any{"type": "string", "description": "case-insensitive substring line filter"},
									"max_lines": map[string]any{"type": "integer"},
									"max_chars": map[string]any{"type": "integer"},
								},
							},
						},
					},
				},
				"return_traces": map[string]any{"type": "boolean", "description": "include per-step filtered trace summary in output (default true)"},
			},
		},
		Execute: func(ctx context.Context, raw json.RawMessage, ec *tool.ExecutionContext) (tool.Result, error) {
			mu.RLock()
			reg := curReg
			before := curBefore
			mu.RUnlock()
			if reg == nil {
				return tool.Errorf("pipeline registry unavailable"), nil
			}
			var in struct {
				Script
				ReturnTraces *bool `json:"return_traces,omitempty"`
			}
			if err := json.Unmarshal(raw, &in); err != nil {
				return tool.Errorf("invalid pipeline JSON: " + err.Error()), nil
			}
			runner, err := NewScriptRunner(ScriptRunnerConfig{
				AllowedTools:   allowedList,
				MaxSteps:       maxSteps,
				MaxOutputBytes: maxOut,
				DefaultTimeout: timeout,
				Invoker: func(stepCtx context.Context, toolName string, args json.RawMessage) (string, error) {
					t, ok := reg.Get(toolName)
					if !ok {
						return "", fmt.Errorf("tool %q not found in session registry", toolName)
					}
					if ec != nil {
						stepCtx = tool.WithExecutionContext(stepCtx, ec)
					}
					if before != nil {
						rewritten, gErr := before(stepCtx, toolName, args)
						if gErr != nil {
							return "", fmt.Errorf("blocked: %v", gErr)
						}
						if len(rewritten) > 0 {
							args = rewritten
						}
					}
					out, callErr := tool.Invoke(tool.WithResultSink(stepCtx, nil), t, string(args), cfg.Scope)
					if callErr != nil {
						return "", callErr
					}
					if strings.HasPrefix(strings.TrimSpace(out), "error:") || strings.HasPrefix(strings.TrimSpace(out), "blocked:") {
						return out, fmt.Errorf("%s", strings.TrimSpace(out))
					}
					return out, nil
				},
			})
			if err != nil {
				return tool.Errorf(err.Error()), nil
			}
			res, runErr := runner.Run(ctx, in.Script)
			returnTraces := in.ReturnTraces == nil || *in.ReturnTraces
			payload := map[string]any{
				"script_name":  res.ScriptName,
				"succeeded":    res.Succeeded,
				"final_output": res.FinalOutput,
				"duration_ms":  res.DurationMS,
			}
			if res.Error != "" {
				payload["error"] = res.Error
			}
			if returnTraces {
				payload["traces"] = res.Traces
			}
			encoded, _ := json.MarshalIndent(payload, "", "  ")
			if runErr != nil {
				return tool.Result{Output: string(encoded), IsError: true}, nil
			}
			return tool.Text(string(encoded)), nil
		},
	})
	return &pipelineTool{Tool: base, mu: &mu, reg: &curReg, beforeStep: &curBefore}
}
