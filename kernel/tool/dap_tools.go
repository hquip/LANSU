package tool

import (
	"context"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"xbai/dap"
	"xbai/llm"
	"xbai/permission"
	"xbai/scope"
)

type dapTool struct {
	name string
}

// DAPTools returns the native Debug Adapter Protocol (DAP) toolset for
// programmatic debugging of Go (dlv dap), Python (debugpy), C/C++/Rust/native
// binaries (lldb-dap, gdb --interpreter=dap), or loopback TCP DAP servers.
func DAPTools() []Tool {
	return []Tool{
		dapTool{"dap_session_start"},
		dapTool{"dap_session_request"},
		dapTool{"dap_session_inspect"},
		dapTool{"dap_session_events"},
		dapTool{"dap_session_stop"},
		dapTool{"dap_session_list"},
	}
}

func (t dapTool) Active() bool { return false }

func (t dapTool) Effects() permission.Effects {
	switch t.name {
	case "dap_session_list", "dap_session_events", "dap_session_inspect":
		return permission.Effects{permission.EffectRead}
	default:
		return permission.Effects{permission.EffectExec}
	}
}

func (t dapTool) IsConcurrencySafe(string) bool {
	return permission.IsReadOnly(t.Effects())
}

func (t dapTool) Spec() llm.ToolSpec {
	switch t.name {
	case "dap_session_start":
		return llm.ToolSpec{
			Name:        t.name,
			Description: "Start and initialize a native Debug Adapter Protocol (DAP) debugger session for white-box or binary dynamic analysis (presets: dlv/go, debugpy/python, lldb-dap/lldb, gdb, or loopback TCP address).",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"adapter":    map[string]any{"type": "string", "description": "Adapter preset: dlv/go, debugpy/python, lldb-dap/lldb, or gdb."},
					"command":    map[string]any{"type": "string", "description": "Explicit stdio debug adapter command."},
					"argv":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Explicit stdio debug adapter argv without shell."},
					"address":    map[string]any{"type": "string", "description": "Loopback TCP DAP endpoint (e.g. 127.0.0.1:2345)."},
					"init_args":  map[string]any{"type": "object", "description": "Optional extra DAP initialize arguments."},
					"timeout_ms": map[string]any{"type": "integer", "description": "Initialize timeout in ms (default 30000)."},
				},
			},
		}
	case "dap_session_request":
		return llm.ToolSpec{
			Name:        t.name,
			Description: "Send a DAP protocol command (launch, attach, setBreakpoints, configurationDone, continue, next, stepIn, stepOut, pause, threads, stackTrace, scopes, variables, evaluate, readMemory, disassemble) with optional event waiting.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":          map[string]any{"type": "string", "description": "DAP session id."},
					"command":     map[string]any{"type": "string", "description": "DAP command name."},
					"arguments":   map[string]any{"type": "object", "description": "DAP command arguments."},
					"wait_events": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional event names to wait for (e.g. [\"stopped\", \"terminated\"])."},
					"wait_ms":     map[string]any{"type": "integer", "description": "Max wait time in ms (default 5000, max 60000)."},
					"timeout_ms":  map[string]any{"type": "integer", "description": "Request timeout in ms (default 30000)."},
				},
				"required": []string{"id", "command"},
			},
		}
	case "dap_session_inspect":
		return llm.ToolSpec{
			Name:        t.name,
			Description: "Capture a stopped-state debugging snapshot in one call: threads, stack frames, scopes, local variables, expression evaluation, readMemory, and disassemble.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":                 map[string]any{"type": "string", "description": "DAP session id."},
					"thread_id":          map[string]any{"type": "integer"},
					"frame_id":           map[string]any{"type": "integer"},
					"stack_levels":       map[string]any{"type": "integer"},
					"max_vars_per_scope": map[string]any{"type": "integer"},
					"expressions":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"eval_context":       map[string]any{"type": "string"},
					"memory_reference":   map[string]any{"type": "string"},
					"memory_offset":      map[string]any{"type": "integer"},
					"memory_count":       map[string]any{"type": "integer"},
					"disassemble_ref":    map[string]any{"type": "string"},
					"disassemble_offset": map[string]any{"type": "integer"},
					"disassemble_count":  map[string]any{"type": "integer"},
					"timeout_ms":         map[string]any{"type": "integer"},
				},
				"required": []string{"id"},
			},
		}
	case "dap_session_events":
		return llm.ToolSpec{
			Name:        t.name,
			Description: "Read or wait for buffered DAP events (stopped, output, exited, terminated) from a debug session.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":           map[string]any{"type": "string"},
					"after_cursor": map[string]any{"type": "integer"},
					"events":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}},
					"wait_ms":      map[string]any{"type": "integer"},
				},
				"required": []string{"id"},
			},
		}
	case "dap_session_stop":
		return llm.ToolSpec{
			Name:        t.name,
			Description: "Disconnect and terminate a DAP debugger session.",
			Parameters: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"id":                 map[string]any{"type": "string"},
					"terminate_debuggee": map[string]any{"type": "boolean"},
				},
				"required": []string{"id"},
			},
		}
	default:
		return llm.ToolSpec{
			Name:        t.name,
			Description: "List active DAP debugger sessions.",
			Parameters:  map[string]any{"type": "object", "properties": map[string]any{}},
		}
	}
}

func (t dapTool) Call(ctx context.Context, args string, _ scope.Scope) (string, error) {
	tc := ExecutionFromContext(ctx)
	owner := ""
	workDir := ""
	var env []string
	if tc != nil {
		owner = tc.AgentID
		workDir = tc.WorkingDir
		env = tc.Env
	}
	marshal := func(v any) (string, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return CaptureOnce(tc, string(raw)), nil
	}

	switch t.name {
	case "dap_session_start":
		var a struct {
			Adapter   string         `json:"adapter"`
			Command   string         `json:"command"`
			Argv      []string       `json:"argv"`
			Address   string         `json:"address"`
			InitArgs  map[string]any `json:"init_args"`
			TimeoutMS int            `json:"timeout_ms"`
		}
		if err := json.Unmarshal([]byte(args), &a); err != nil {
			return "", err
		}
		if tc != nil && tc.RestrictHostSubprocess && strings.TrimSpace(a.Address) == "" {
			return "", fmt.Errorf("dap_session_start refuses to spawn a host debugger process while RequireShellSandbox is active without an isolation backend; connect to a loopback DAP server via address (e.g. 127.0.0.1:2345), enable sandbox, or set LANSU_ALLOW_HOST_DEBUGGER=1")
		}
		cctx, cancel := context.WithTimeout(ctx, clampDAPTimeout(a.TimeoutMS, 30*time.Second))
		defer cancel()
		s, initResp, err := dap.DefaultManager.Start(cctx, dap.StartOptions{
			Owner:    owner,
			Root:     workDir,
			Adapter:  a.Adapter,
			Command:  a.Command,
			Argv:     a.Argv,
			Address:  a.Address,
			Env:      env,
			InitArgs: a.InitArgs,
		})
		if err != nil {
			return "", err
		}
		return marshal(map[string]any{
			"id":           s.ID,
			"summary":      s.Summary(),
			"capabilities": initResp.Body,
		})

	case "dap_session_request":
		var a struct {
			ID         string         `json:"id"`
			Command    string         `json:"command"`
			Arguments  map[string]any `json:"arguments"`
			WaitEvents []string       `json:"wait_events"`
			WaitMS     int            `json:"wait_ms"`
			TimeoutMS  int            `json:"timeout_ms"`
		}
		if err := json.Unmarshal([]byte(args), &a); err != nil {
			return "", err
		}
		s, err := dap.DefaultManager.Get(a.ID, owner)
		if err != nil {
			return "", err
		}
		if strings.EqualFold(strings.TrimSpace(a.Command), "setBreakpoints") && a.Arguments != nil && workDir != "" {
			if src, ok := a.Arguments["source"].(map[string]any); ok {
				if rawPath, ok := src["path"].(string); ok && strings.TrimSpace(rawPath) != "" && !filepath.IsAbs(rawPath) {
					if resolved, rErr := workspaceFile(workDir, rawPath); rErr == nil {
						src["path"] = resolved
					}
				}
			}
		}
		cursorBefore := s.Summary().LastEventCursor
		cctx, cancel := context.WithTimeout(ctx, clampDAPTimeout(a.TimeoutMS, 30*time.Second))
		defer cancel()
		resp, err := s.Request(cctx, a.Command, a.Arguments)
		if err != nil {
			return "", err
		}
		out := map[string]any{
			"response": resp,
			"summary":  s.Summary(),
		}
		if len(a.WaitEvents) > 0 && resp.Success {
			waitDur := clampDAPTimeout(a.WaitMS, 5*time.Second)
			if waitDur > time.Minute {
				waitDur = time.Minute
			}
			events, nextCursor := s.Events(cctx, cursorBefore, a.WaitEvents, waitDur)
			out["events"] = events
			out["event_cursor"] = nextCursor
			out["summary"] = s.Summary()
		}
		return marshal(out)

	case "dap_session_inspect":
		var a struct {
			ID                string   `json:"id"`
			ThreadID          int      `json:"thread_id"`
			FrameID           int      `json:"frame_id"`
			StackLevels       int      `json:"stack_levels"`
			MaxVarsPerScope   int      `json:"max_vars_per_scope"`
			Expressions       []string `json:"expressions"`
			EvalContext       string   `json:"eval_context"`
			MemoryReference   string   `json:"memory_reference"`
			MemoryOffset      int      `json:"memory_offset"`
			MemoryCount       int      `json:"memory_count"`
			DisassembleRef    string   `json:"disassemble_ref"`
			DisassembleOffset int      `json:"disassemble_offset"`
			DisassembleCount  int      `json:"disassemble_count"`
			TimeoutMS         int      `json:"timeout_ms"`
		}
		if err := json.Unmarshal([]byte(args), &a); err != nil {
			return "", err
		}
		s, err := dap.DefaultManager.Get(a.ID, owner)
		if err != nil {
			return "", err
		}
		cctx, cancel := context.WithTimeout(ctx, clampDAPTimeout(a.TimeoutMS, 30*time.Second))
		defer cancel()
		snap, err := s.Inspect(cctx, dap.InspectOptions{
			ThreadID:          a.ThreadID,
			FrameID:           a.FrameID,
			StackLevels:       a.StackLevels,
			MaxVarsPerScope:   a.MaxVarsPerScope,
			Expressions:       a.Expressions,
			EvalContext:       a.EvalContext,
			MemoryReference:   a.MemoryReference,
			MemoryOffset:      a.MemoryOffset,
			MemoryCount:       a.MemoryCount,
			DisassembleRef:    a.DisassembleRef,
			DisassembleOffset: a.DisassembleOffset,
			DisassembleCount:  a.DisassembleCount,
		})
		if err != nil {
			return "", err
		}
		return marshal(snap)

	case "dap_session_events":
		var a struct {
			ID          string   `json:"id"`
			AfterCursor int64    `json:"after_cursor"`
			Events      []string `json:"events"`
			WaitMS      int      `json:"wait_ms"`
		}
		if err := json.Unmarshal([]byte(args), &a); err != nil {
			return "", err
		}
		s, err := dap.DefaultManager.Get(a.ID, owner)
		if err != nil {
			return "", err
		}
		wait := time.Duration(a.WaitMS) * time.Millisecond
		if wait < 0 {
			wait = 0
		}
		if wait > time.Minute {
			wait = time.Minute
		}
		items, cursor := s.Events(ctx, a.AfterCursor, a.Events, wait)
		return marshal(map[string]any{
			"events":       items,
			"event_cursor": cursor,
			"summary":      s.Summary(),
		})

	case "dap_session_stop":
		var a struct {
			ID                string `json:"id"`
			TerminateDebuggee *bool  `json:"terminate_debuggee"`
		}
		if err := json.Unmarshal([]byte(args), &a); err != nil {
			return "", err
		}
		terminate := true
		if a.TerminateDebuggee != nil {
			terminate = *a.TerminateDebuggee
		}
		if err := dap.DefaultManager.Stop(ctx, a.ID, owner, terminate); err != nil {
			return "", err
		}
		return marshal(map[string]any{"stopped": a.ID})

	case "dap_session_list":
		return marshal(dap.DefaultManager.List(owner))
	}
	return "", fmt.Errorf("unknown dap tool %s", t.name)
}

func clampDAPTimeout(ms int, fallback time.Duration) time.Duration {
	if ms <= 0 {
		return fallback
	}
	d := time.Duration(ms) * time.Millisecond
	if d > 2*time.Minute {
		return 2 * time.Minute
	}
	return d
}
