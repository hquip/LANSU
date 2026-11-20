package embedded

import (
	xbai "xbai/agentcore"
	agentloop "xbai/harness"
	models "xbai/scope"
)

// BuiltinToolCatalog registers definitions only. It never calls a tool,
// starts a session, enumerates workspace content or runs a subprocess.
func BuiltinToolCatalog(workspace, profile string) ([]ModelToolSpec, error) {
	reg := agentloop.NewRegistry()
	if err := xbai.RegisterCLITools(reg, xbai.CLIRegistrationOptions{Profile: profile, WorkspaceRoot: workspace}); err != nil {
		return nil, err
	}
	return reg.Specs(), nil
}
func ScopeAllowsURL(raw string, domains, urls, excluded []string) bool {
	_, ok := agentloop.URLInScope(raw, models.Scope{AllowedDomains: domains, AllowedURLs: urls, ExcludedTargets: excluded})
	return ok
}

type BuiltinToolDefinition struct {
	Spec    ModelToolSpec `json:"spec"`
	Effects []string      `json:"effects"`
	Active  bool          `json:"active"`
}

func BuiltinToolMetadata(workspace, profile string) ([]BuiltinToolDefinition, error) {
	reg := agentloop.NewRegistry()
	if err := xbai.RegisterCLITools(reg, xbai.CLIRegistrationOptions{Profile: profile, WorkspaceRoot: workspace}); err != nil {
		return nil, err
	}
	out := []BuiltinToolDefinition{}
	for _, name := range reg.Names() {
		tool, _ := reg.Get(name)
		effects := []string{}
		for _, effect := range agentloop.ToolEffects(tool, "{}") {
			effects = append(effects, string(effect))
		}
		out = append(out, BuiltinToolDefinition{tool.Spec(), effects, tool.Active()})
	}
	return out, nil
}
