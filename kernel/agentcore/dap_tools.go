package agentcore

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"time"

	"xbai/dap"
	agentloop "xbai/harness"
	"xbai/llm"
	"xbai/permission"
	models "xbai/scope"
)

// RegisterDAPTools registers native Debug Adapter Protocol (DAP) tools rooted
// at root for programmatic debugging (dlv dap, debugpy, lldb-dap, gdb).
func RegisterDAPTools(reg *agentloop.Registry, root string, owners ...string) {
	owner := ""
	if len(owners) > 0 {
		owner = strings.TrimSpace(owners[0])
	}
	base := workspaceTool{Root: root, Owner: owner}
	reg.Register(&DAPSessionStartTool{workspaceTool: base})
	reg.Register(&DAPSessionRequestTool{workspaceTool: base})
	reg.Register(&DAPSessionInspectTool{Owner: owner})
	reg.Register(&DAPSessionEventsTool{Owner: owner})
	reg.Register(&DAPSessionStopTool{Owner: owner})
	reg.Register(&DAPSessionListTool{Owner: owner})
}

type DAPSessionStartTool struct{ workspaceTool }
type DAPSessionRequestTool struct{ workspaceTool }
type DAPSessionInspectTool struct{ Owner string }
type DAPSessionEventsTool struct{ Owner string }
type DAPSessionStopTool struct{ Owner string }
type DAPSessionListTool struct{ Owner string }

func (t *DAPSessionStartTool) Active() bool   { return false }
func (t *DAPSessionRequestTool) Active() bool { return false }
func (t *DAPSessionInspectTool) Active() bool { return false }
func (t *DAPSessionEventsTool) Active() bool  { return false }
func (t *DAPSessionStopTool) Active() bool    { return false }
func (t *DAPSessionListTool) Active() bool    { return false }

func (t *DAPSessionStartTool) Effects() permission.Effects {
	return permission.Effects{permission.EffectExec}
}
func (t *DAPSessionRequestTool) Effects() permission.Effects {
	return permission.Effects{permission.EffectExec}
}
func (t *DAPSessionInspectTool) Effects() permission.Effects {
	return permission.Effects{permission.EffectRead}
}
func (t *DAPSessionEventsTool) Effects() permission.Effects {
	return permission.Effects{permission.EffectRead}
}
func (t *DAPSessionStopTool) Effects() permission.Effects {
	return permission.Effects{permission.EffectExec}
}
func (t *DAPSessionListTool) Effects() permission.Effects {
	return permission.Effects{permission.EffectRead}
}

func (t *DAPSessionStartTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_dap_session_start",
		Description: "Start and initialize a persistent Debug Adapter Protocol (DAP) debugger session over stdio or loopback TCP (presets: dlv/go, debugpy/python, lldb-dap/lldb, gdb, or custom command/argv).",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"adapter":    map[string]any{"type": "string", "description": "Adapter preset: dlv/go, debugpy/python, lldb-dap/lldb, or gdb."},
				"command":    map[string]any{"type": "string", "description": "Explicit stdio debug adapter command (alternative to adapter preset)."},
				"argv":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Explicit stdio debug adapter argv without shell."},
				"address":    map[string]any{"type": "string", "description": "Loopback TCP DAP address (e.g. 127.0.0.1:2345)."},
				"init_args":  map[string]any{"type": "object", "description": "Optional extra DAP initialize arguments."},
				"timeout_ms": map[string]any{"type": "integer", "description": "Initialize timeout in milliseconds (default 30000, max 120000)."},
			},
		},
	}
}

func (t *DAPSessionStartTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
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
	timeout := dapTimeout(a.TimeoutMS, 30*time.Second)
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	s, initResp, err := dap.DefaultManager.Start(cctx, dap.StartOptions{
		Owner:    t.Owner,
		Root:     t.Root,
		Adapter:  a.Adapter,
		Command:  a.Command,
		Argv:     a.Argv,
		Address:  a.Address,
		InitArgs: a.InitArgs,
	})
	if err != nil {
		return "", err
	}
	return jsonTool(map[string]any{
		"id":           s.ID,
		"summary":      s.Summary(),
		"capabilities": initResp.Body,
	}, 24000)
}

func (t *DAPSessionRequestTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_dap_session_request",
		Description: "Send a DAP command (launch, attach, setBreakpoints, configurationDone, continue, next, stepIn, stepOut, pause, threads, stackTrace, scopes, variables, evaluate, readMemory, disassemble) to an active session, optionally waiting for follow-up events such as stopped or terminated.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":          map[string]any{"type": "string", "description": "DAP session id."},
				"command":     map[string]any{"type": "string", "description": "DAP request command name."},
				"arguments":   map[string]any{"type": "object", "description": "DAP request arguments object."},
				"wait_events": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional DAP event names to wait for after the request succeeds (e.g. [\"stopped\", \"terminated\"])."},
				"wait_ms":     map[string]any{"type": "integer", "description": "Max milliseconds to wait for wait_events (default 5000, max 60000)."},
				"timeout_ms":  map[string]any{"type": "integer", "description": "Request timeout in milliseconds (default 30000, max 120000)."},
				"max_bytes":   map[string]any{"type": "integer"},
			},
			"required": []string{"id", "command"},
		},
	}
}

func (t *DAPSessionRequestTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	var a struct {
		ID         string         `json:"id"`
		Command    string         `json:"command"`
		Arguments  map[string]any `json:"arguments"`
		WaitEvents []string       `json:"wait_events"`
		WaitMS     int            `json:"wait_ms"`
		TimeoutMS  int            `json:"timeout_ms"`
		MaxBytes   int            `json:"max_bytes"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	s, err := dap.DefaultManager.Get(a.ID, t.Owner)
	if err != nil {
		return "", err
	}
	// Resolve relative source.path inside setBreakpoints against workspace root.
	if strings.EqualFold(strings.TrimSpace(a.Command), "setBreakpoints") && a.Arguments != nil {
		if src, ok := a.Arguments["source"].(map[string]any); ok {
			if rawPath, ok := src["path"].(string); ok && strings.TrimSpace(rawPath) != "" && !filepath.IsAbs(rawPath) {
				if resolved, rErr := t.resolve(rawPath); rErr == nil {
					src["path"] = resolved
				}
			}
		}
	}
	cursorBefore := s.Summary().LastEventCursor
	timeout := dapTimeout(a.TimeoutMS, 30*time.Second)
	cctx, cancel := context.WithTimeout(ctx, timeout)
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
		waitDur := dapTimeout(a.WaitMS, 5*time.Second)
		if waitDur > time.Minute {
			waitDur = time.Minute
		}
		events, nextCursor := s.Events(cctx, cursorBefore, a.WaitEvents, waitDur)
		out["events"] = events
		out["event_cursor"] = nextCursor
		out["summary"] = s.Summary()
	}
	maxBytes := a.MaxBytes
	if maxBytes <= 0 || maxBytes > 64000 {
		maxBytes = 30000
	}
	return jsonTool(out, maxBytes)
}

func (t *DAPSessionInspectTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_dap_session_inspect",
		Description: "Collect a structured stopped-state debugging snapshot in one call: threads, stackTrace, scopes, variables, plus optional expression evaluations, readMemory, and disassemble.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":                 map[string]any{"type": "string", "description": "DAP session id."},
				"thread_id":          map[string]any{"type": "integer", "description": "Optional thread id (defaults to last stopped thread)."},
				"frame_id":           map[string]any{"type": "integer", "description": "Optional stack frame id (defaults to top frame)."},
				"stack_levels":       map[string]any{"type": "integer", "description": "Max stack frames to return (default 10, max 50)."},
				"max_vars_per_scope": map[string]any{"type": "integer", "description": "Max variables per scope (default 40, max 100)."},
				"expressions":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Expressions to evaluate in the selected frame."},
				"eval_context":       map[string]any{"type": "string", "description": "DAP evaluate context: watch (default), repl, or hover."},
				"memory_reference":   map[string]any{"type": "string", "description": "Optional memory reference/address for readMemory."},
				"memory_offset":      map[string]any{"type": "integer"},
				"memory_count":       map[string]any{"type": "integer", "description": "Bytes to read via readMemory (max 4096)."},
				"disassemble_ref":    map[string]any{"type": "string", "description": "Optional memory reference/address for disassemble."},
				"disassemble_offset": map[string]any{"type": "integer"},
				"disassemble_count":  map[string]any{"type": "integer", "description": "Instructions to disassemble (max 128)."},
				"timeout_ms":         map[string]any{"type": "integer"},
			},
			"required": []string{"id"},
		},
	}
}

func (t *DAPSessionInspectTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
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
	s, err := dap.DefaultManager.Get(a.ID, t.Owner)
	if err != nil {
		return "", err
	}
	cctx, cancel := context.WithTimeout(ctx, dapTimeout(a.TimeoutMS, 30*time.Second))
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
	return jsonTool(snap, 32000)
}

func (t *DAPSessionEventsTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_dap_session_events",
		Description: "Read or wait for buffered DAP events (stopped, output, breakpoint, exited, terminated) from an active debug session.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":           map[string]any{"type": "string", "description": "DAP session id."},
				"after_cursor": map[string]any{"type": "integer", "description": "Only return events with cursor > after_cursor."},
				"events":       map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "Optional event name filter."},
				"wait_ms":      map[string]any{"type": "integer", "description": "Optional wait duration in ms if no matching events yet (max 60000)."},
			},
			"required": []string{"id"},
		},
	}
}

func (t *DAPSessionEventsTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	var a struct {
		ID          string   `json:"id"`
		AfterCursor int64    `json:"after_cursor"`
		Events      []string `json:"events"`
		WaitMS      int      `json:"wait_ms"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	s, err := dap.DefaultManager.Get(a.ID, t.Owner)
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
	return jsonTool(map[string]any{
		"events":       items,
		"event_cursor": cursor,
		"summary":      s.Summary(),
	}, 24000)
}

func (t *DAPSessionStopTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_dap_session_stop",
		Description: "Disconnect and terminate a persistent DAP debugger session.",
		Parameters: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"id":                 map[string]any{"type": "string", "description": "DAP session id."},
				"terminate_debuggee": map[string]any{"type": "boolean", "description": "Whether to terminate the debuggee on disconnect (defaults to true)."},
			},
			"required": []string{"id"},
		},
	}
}

func (t *DAPSessionStopTool) Call(ctx context.Context, args string, _ models.Scope) (string, error) {
	var a struct {
		ID                string `json:"id"`
		TerminateDebuggee *bool  `json:"terminate_debuggee"`
	}
	if err := json.Unmarshal([]byte(args), &a); err != nil {
		return "", err
	}
	if strings.TrimSpace(a.ID) == "" {
		return "", errors.New("dap session id is required")
	}
	terminate := true
	if a.TerminateDebuggee != nil {
		terminate = *a.TerminateDebuggee
	}
	if err := dap.DefaultManager.Stop(ctx, a.ID, t.Owner, terminate); err != nil {
		return "", err
	}
	return jsonTool(map[string]any{"stopped": a.ID}, 4000)
}

func (t *DAPSessionListTool) Spec() llm.ToolSpec {
	return llm.ToolSpec{
		Name:        "workspace_dap_session_list",
		Description: "List active persistent DAP debugger sessions.",
		Parameters:  emptyObjectSchema(),
	}
}

func (t *DAPSessionListTool) Call(_ context.Context, _ string, _ models.Scope) (string, error) {
	return jsonTool(dap.DefaultManager.List(t.Owner), 12000)
}

func dapTimeout(ms int, fallback time.Duration) time.Duration {
	if ms <= 0 {
		return fallback
	}
	d := time.Duration(ms) * time.Millisecond
	if d > 2*time.Minute {
		return 2 * time.Minute
	}
	return d
}
