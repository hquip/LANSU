package cliapp

import (
	"context"
	"fmt"
	"strings"

	agentloop "xbai/harness"
	"xbai/hook"
	"xbai/llm"
	"xbai/permission"
	"xbai/tool"
)

// HostRuntimeOptions belongs to one command invocation. It cannot widen scope
// or bypass approval. A role supplements the default system prompt, and a tool
// allowlist removes tools from the registry actually used for model execution.
type HostRuntimeOptions struct {
	PlanApprove          permission.PlanApprover
	SkillToolGates       map[string][]string
	Hooks                *hook.Hooks
	AskUser              tool.AskUserFunc
	SystemPrompt         string
	AllowedTools         []string
	AllowMissingTools    bool
	DisableConfiguredMCP bool
	UserImages           []llm.VisionImage
	ContextSnapshot      func(context.Context) (string, error)
	VisibleToolNames     func(context.Context) ([]string, error)
	PrepareToolArguments func(context.Context, string, string) (string, error)
	BeforeTool           func(context.Context, string, string) (context.Context, error)
	ToolSpecTransform    func(llm.ToolSpec) llm.ToolSpec
	ModelProviderWrap    func(config llm.Provider) llm.Provider
	ModelProviderObserve func(llm.Provider) llm.Provider
}

// Only explicitly supplied host tools participate in host visibility. Engine
// builtins retain their existing role/policy restrictions; returned names are
// intersected with the already restricted registry, never mounted dynamically.
func (a *App) hostVisibleToolNames(reg *agentloop.Registry) func(context.Context) ([]string, error) {
	if a.HostRuntime.VisibleToolNames == nil {
		return nil
	}
	hostNames := make(map[string]bool, len(a.HostTools))
	for _, tool := range a.HostTools {
		hostNames[tool.Spec().Name] = true
	}
	return func(ctx context.Context) ([]string, error) {
		visible, err := a.HostRuntime.VisibleToolNames(ctx)
		if err != nil {
			return nil, err
		}
		allowed := make(map[string]bool, len(visible))
		for _, name := range visible {
			allowed[name] = true
		}
		var names []string
		for _, name := range reg.Names() {
			if !hostNames[name] || allowed[name] {
				names = append(names, name)
			}
		}
		return names, nil
	}
}

func restrictHostRegistry(reg *agentloop.Registry, options HostRuntimeOptions) (*agentloop.Registry, error) {
	if len(options.AllowedTools) == 0 {
		return reg, nil
	}
	allowed := make(map[string]bool, len(options.AllowedTools))
	for _, name := range options.AllowedTools {
		if strings.TrimSpace(name) != name || name == "" {
			return nil, fmt.Errorf("agent preset has an invalid tool name")
		}
		if _, exists := reg.Get(name); !exists && !options.AllowMissingTools {
			return nil, fmt.Errorf("agent preset tool %q is unknown or unavailable for this task", name)
		}
		allowed[name] = true
	}
	for _, name := range reg.Names() {
		if !allowed[name] {
			reg.Unregister(name)
		}
	}
	return reg, nil
}
