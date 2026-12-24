package session

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"xbai/config"
	"xbai/llm"
	"xbai/permission"
	"xbai/sandbox"
	"xbai/tool"
)

// HostTools lets another agent executor use the same concrete tools, workspace
// boundary, permissions and application hooks as a native session.
type HostTools struct {
	opts      Options
	registry  *tool.Registry
	jobs      *tool.ProcessManager
	isolation *sandbox.Runner
	serial    sync.RWMutex
}

func NewHostTools(ctx context.Context, opts Options) (*HostTools, error) {
	h := &HostTools{opts: opts, registry: tool.NewRegistry()}
	var isolation *sandbox.Runner
	cfg, err := RuntimeConfiguration(ctx)
	if err != nil {
		return nil, err
	}
	if opts.Runtime != nil {
		cfg = opts.Runtime
		if err = cfg.Validate(); err != nil {
			return nil, err
		}
	}
	effective := filterDisallowedTools(opts.Tools, opts.DisallowedTools)
	if cfg != nil && sandbox.Enabled(cfg.Sandbox) && needsHostIsolation(effective) {
		isolation, err = sandbox.New(ctx, cfg.Sandbox, opts.WorkingDir)
		if err != nil {
			return nil, err
		}
		h.isolation = isolation
	}
	allowHostShell := cfg != nil && config.NormalizedSandboxProfile(cfg.Sandbox.Profile) == "host"
	for _, candidate := range effective {
		name := candidate.Spec().Name
		if opts.RequireShellSandbox && isolation == nil && !allowHostShell && (name == "Bash" || strings.HasPrefix(strings.ToLower(name), "shell_")) {
			continue
		}
		if isolation != nil && sandbox.HostToolSupported(name) {
			candidate = isolated{Tool: candidate, runner: isolation, readonly: opts.PermissionMode == permission.ModeReadonly, root: opts.WorkingDir}
		}
		h.registry.Register(candidate)
	}
	if opts.Todos != nil && !permission.MatchesRules(opts.DisallowedTools, "TodoWrite") {
		h.registry.Register(opts.Todos.Tool())
	}
	researchOpts := opts
	if permission.MatchesRules(opts.DisallowedTools, "WebFetch") {
		researchOpts.EnableWebFetch = false
	}
	if permission.MatchesRules(opts.DisallowedTools, "WebSearch") {
		researchOpts.EnableWebSearch = false
	}
	tmp := &Session{options: researchOpts, tools: h.registry}
	tmp.addResearchTools()
	h.jobs = tool.NewProcessManager(opts.SessionID)
	return h, nil
}

func filterDisallowedTools(tools []tool.Tool, disallowed []string) []tool.Tool {
	if len(disallowed) == 0 {
		return tools
	}
	out := make([]tool.Tool, 0, len(tools))
	for _, candidate := range tools {
		if permission.MatchesRules(disallowed, candidate.Spec().Name) {
			continue
		}
		out = append(out, candidate)
	}
	return out
}

// Controllers with only application tools do not launch workspace processes.
// Keep the isolation probe on every session that can expose local execution.
func needsHostIsolation(tools []tool.Tool) bool {
	for _, candidate := range tools {
		name := candidate.Spec().Name
		if sandbox.HostToolSupported(name) || sandbox.Supported(name) || strings.HasPrefix(strings.ToLower(name), "shell_") {
			return true
		}
	}
	return false
}

func (h *HostTools) Close() error {
	if h.isolation != nil {
		h.isolation.Close()
	}
	return h.jobs.Close()
}
func (h *HostTools) Specs() []llm.ToolSpec { return h.registry.Specs() }

func (h *HostTools) Call(ctx context.Context, name string, args json.RawMessage, id string) (tool.Result, error) {
	t, ok := h.registry.Get(name)
	if !ok {
		return tool.Result{}, fmt.Errorf("tool is unavailable in this session")
	}
	// Non-concurrent tools retain their session-level serialization even when
	// an external executor sends parallel MCP calls.
	if !tool.ConcurrencySafe(t, string(args)) {
		h.serial.Lock()
		defer h.serial.Unlock()
	} else {
		h.serial.RLock()
		defer h.serial.RUnlock()
	}
	if h.opts.UnlockSet != nil {
		for _, deferred := range h.opts.DeferredTools {
			if deferred == name && !h.opts.UnlockSet.Has(name) {
				return tool.Result{}, fmt.Errorf("load the required skill before using this tool")
			}
		}
	}
	ctx = tool.WithCallInfo(ctx, tool.CallInfo{ID: id, Name: name, SessionID: h.opts.SessionID, Arguments: string(args)})
	execution := &tool.ExecutionContext{WorkingDir: h.opts.WorkingDir, AgentID: h.opts.SessionID, ToolUseID: id, ReadRoots: h.opts.ReadRoots, OutputDir: h.opts.ToolOutputDir, MaxOutputChars: h.opts.MaxToolOutputChars, Env: h.opts.BashEnv, Tasks: h.jobs}
	ctx = tool.WithExecutionContext(ctx, execution)
	pc := permission.PolicyContext{Mode: h.opts.PermissionMode, WorkingDir: h.opts.WorkingDir, Allowed: h.opts.AllowedTools, Disallowed: h.opts.DisallowedTools}
	if h.opts.PermissionMode == permission.ModeReadonly {
		pc.Mode = permission.ModeReadonly
	}
	rules := permission.Rules{Context: func() permission.PolicyContext { return pc }, Ask: h.opts.CanUseTool, Inspect: func(ctx context.Context, r permission.ApprovalRequest) permission.CheckResult {
		return tool.Inspect(ctx, t, r.Args, pc)
	}}
	prepare := func(raw []byte) (string, error) {
		prepared, err := tool.PrepareArguments(t, string(raw))
		if err != nil {
			return "", err
		}
		if !tool.AcceptsRawInput(t) {
			if err = tool.ValidateInput(tool.NormalizeSchema(t.Spec().Parameters), json.RawMessage(prepared)); err != nil {
				return "", err
			}
		}
		return prepared, nil
	}
	prepared, err := prepare(args)
	if err != nil {
		return tool.Result{}, err
	}
	approve := func(input string) (string, error) {
		decision, err := rules.Approve(ctx, permission.ApprovalRequest{Tool: name, Args: input, Effects: tool.ToolEffects(t, input)})
		if err != nil {
			return "", err
		}
		if !decision.Allowed {
			return "", fmt.Errorf("%s", decision.Reason)
		}
		if decision.Arguments != nil {
			return prepare([]byte(*decision.Arguments))
		}
		return input, nil
	}
	prepared, err = approve(prepared)
	if err != nil {
		return tool.Result{}, err
	}
	if h.opts.Hooks != nil {
		blocked, reason, updated := h.opts.Hooks.PreToolUse(ctx, name, []byte(prepared))
		if blocked {
			return tool.Result{}, fmt.Errorf("%s", reason)
		}
		if len(updated) > 0 && string(updated) != prepared {
			prepared, err = prepare(updated)
			if err == nil {
				prepared, err = approve(prepared)
			}
			if err != nil {
				return tool.Result{}, err
			}
		}
	}
	result, err := tool.CallResult(ctx, t, json.RawMessage(prepared), execution)
	if h.opts.Hooks != nil {
		out := result.Flatten()
		if err != nil {
			out = err.Error()
		}
		h.opts.Hooks.PostToolUse(ctx, name, []byte(prepared), []byte(out), err != nil || result.IsError)
	}
	return result, err
}
