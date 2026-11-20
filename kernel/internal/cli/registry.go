package cliapp

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"strings"

	xbai "xbai/agentcore"
	"xbai/config"
	"xbai/contextview"
	agentloop "xbai/harness"
	"xbai/llm"
	"xbai/memory"
	policy "xbai/permission"
	pentestplan "xbai/plan"
	securityreport "xbai/report"
	"xbai/sandbox"
	models "xbai/scope"
	skills "xbai/skill"
	"xbai/subagent"
	"xbai/tool"
	"xbai/tool/local"
)

func (a *App) buildRegistry(ctx context.Context, st *state, f *flags, approver policy.Approver) (*agentloop.Registry, error) {
	reg := agentloop.NewRegistry()
	for _, tool := range a.HostTools {
		reg.Register(tool)
	}
	profile := st.cfg.Runtime.ToolProfile
	if f != nil && (f.pentestMode || f.codeAuditMode) {
		profile = xbai.CLIProfilePentest
	}
	securityMode := strings.EqualFold(profile, xbai.CLIProfilePentest)
	if err := xbai.RegisterCLITools(reg, xbai.CLIRegistrationOptions{
		Profile: profile, WorkspaceRoot: st.root,
		DataDir: st.dataDir, SessionDir: st.sessionDir, ThreadID: f.sessionID,
		SecurityAssessment: securityAssessmentFor(f),
	}); err != nil {
		return nil, err
	}
	if f != nil && f.pentestMode && strings.TrimSpace(f.sessionID) != "" {
		pentestplan.RegisterTools(reg, filepath.Join(st.dataDir, "pentest_plans"), f.sessionID,
			func(planID string, plan *pentestplan.Plan, gate pentestplan.GateResult) pentestplan.GateResult {
				return validatePentestEvidenceReferences(st.dataDir, planID, plan, gate)
			})
	}
	if st.skills != nil {
		for _, tool := range skills.Tools(st.skills) {
			reg.Register(tool)
		}
	}
	if st.memory != nil && st.memory.Enabled() {
		for _, tool := range memory.Tools(st.memory, st.root) {
			if securityMode && tool.Spec().Name == "save_memory" {
				continue
			}
			reg.Register(tool)
		}
	}
	if f.localTools && !f.noLocalTools && !sandbox.Enabled(st.cfg.Runtime.Sandbox) {
		localTools, localErr := localtool.LoadManifests(st.root)
		if localErr != nil {
			fmt.Fprintf(a.Err, "! local tools: %v\n", localErr)
		} else {
			for _, tool := range localTools {
				name := strings.TrimSpace(tool.Spec().Name)
				if _, exists := reg.Get(name); exists {
					fmt.Fprintf(a.Err, "! local tool %s ignored: built-in name already exists\n", name)
					continue
				}
				reg.Register(wrapSecurityExtension(securityMode, tool))
			}
		}
	}
	if !sandbox.Enabled(st.cfg.Runtime.Sandbox) && !a.HostRuntime.DisableConfiguredMCP && st.cfg.MCP.Enabled && st.mcp != nil && st.mcp.Configured() {
		var tools []agentloop.Tool
		var warnings []string
		if trustedMCPStartup(f, securityMode) {
			tools, warnings = st.mcp.EnsureToolsApprovedTrusted(ctx, approver)
		} else {
			tools, warnings = st.mcp.EnsureToolsApproved(ctx, approver)
		}
		for _, warning := range warnings {
			fmt.Fprintf(a.Err, "! MCP: %s\n", warning)
		}
		for _, tool := range tools {
			name := strings.TrimSpace(tool.Spec().Name)
			if _, exists := reg.Get(name); exists {
				fmt.Fprintf(a.Err, "! MCP tool %s ignored: tool name already exists\n", name)
				continue
			}
			reg.Register(wrapSecurityExtension(securityMode, tool))
			st.mcpToolNames = append(st.mcpToolNames, name)
		}
	}
	if _, exists := reg.Get("read_tool_output"); !exists {
		reg.Register(&tool.OutputReadTool{})
	}
	if st.cfg.Runtime.Subagents {
		for _, kind := range []string{"subagent_start", "subagent_status", "subagent_wait", "subagent_cancel"} {
			if _, ok := reg.Get(kind); !ok {
				reg.Register(&subagent.ControlTool{Kind: kind, MaxDepth: st.cfg.Runtime.SubagentMaxDepth})
			}
		}

		if _, exists := reg.Get("subagent_run"); !exists {
			reg.Register(&subagent.SubagentTool{MaxDepth: st.cfg.Runtime.SubagentMaxDepth})
		}
		if _, exists := reg.Get("subagent_parallel"); !exists {
			reg.Register(&subagent.ParallelTool{})
		}
	}
	if ask := a.questionHandler(f); ask != nil {
		if _, exists := reg.Get("ask_user"); !exists {
			reg.Register(&tool.AskUserTool{Ask: ask})
		}
	}
	a.registerRuntimePlaceholders(reg, st, f)
	if config.ArchivedContext(st.cfg.Runtime.ContextBackend) {
		for _, name := range []string{"compress_context", "read_context_archive", "read_context_message"} {
			if _, exists := reg.Get(name); !exists {
				reg.Register(&contextview.Tool{Kind: name})
			}
		}
	}
	if st.cfg.Runtime.PlanningEnabled || st.cfg.Runtime.StartInPlan {
		for _, exit := range []bool{false, true} {
			t := &tool.PlanModeTool{Exit: exit}
			if _, exists := reg.Get(t.Spec().Name); !exists {
				reg.Register(t)
			}
		}
	}
	if st.cfg.Web.Enabled {
		for _, search := range []bool{false, true} {
			t := &tool.WebTool{Config: st.cfg.Web, Search: search}
			if _, exists := reg.Get(t.Spec().Name); !exists {
				reg.Register(t)
			}
		}
	}
	return restrictHostRegistry(reg, a.HostRuntime)
}

type securityExtensionTool struct {
	inner agentloop.Tool
}

func wrapSecurityExtension(securityMode bool, tool agentloop.Tool) agentloop.Tool {
	if tool == nil || !securityMode {
		return tool
	}
	return &securityExtensionTool{inner: tool}
}

func trustedMCPStartup(f *flags, securityMode bool) bool {
	return f != nil && f.mcp && !securityMode
}

func securityToolMode(st *state, f *flags) bool {
	if f != nil && (f.pentestMode || f.codeAuditMode) {
		return true
	}
	return st != nil && st.cfg != nil && strings.EqualFold(st.cfg.Runtime.ToolProfile, xbai.CLIProfilePentest)
}

func (t *securityExtensionTool) Spec() llm.ToolSpec {
	if t == nil || t.inner == nil {
		return llm.ToolSpec{}
	}
	return t.inner.Spec()
}

func (t *securityExtensionTool) Active() bool {
	return t != nil && t.inner != nil && t.inner.Active()
}

func (t *securityExtensionTool) EffectsFor(args string) policy.Effects {
	if t == nil || t.inner == nil {
		return policy.Effects{policy.EffectUnknown}
	}
	effects := append(agentloop.ToolEffects(t.inner, args), policy.EffectUnknown)
	return effects.Normalize()
}

func (t *securityExtensionTool) Call(ctx context.Context, args string, scope models.Scope) (string, error) {
	if t == nil || t.inner == nil {
		return "", errors.New("security extension tool is unavailable")
	}
	return t.inner.Call(ctx, args, scope)
}

func securityAssessmentFor(f *flags) securityreport.AssessmentType {
	if f != nil && f.codeAuditMode {
		return securityreport.AssessmentWhiteBox
	}
	if f != nil && f.pentestMode {
		return securityreport.AssessmentBlackBox
	}
	return ""
}
