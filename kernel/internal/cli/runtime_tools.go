package cliapp

import (
	"xbai/harness"
	"xbai/subagent"
	"xbai/tool"
)

// Preset allowlists may name runtime-bound capabilities before the session
// engine installs their concrete handlers. Unavailable capabilities still fail.
func (a *App) registerRuntimePlaceholders(reg *harness.Registry, st *state, f *flags) {
	for _, name := range a.HostRuntime.AllowedTools {
		if _, exists := reg.Get(name); exists {
			continue
		}
		switch name {
		case "read_tool_output":
			reg.Register(&tool.OutputReadTool{})
		case "ask_user":
			if ask := a.questionHandler(f); ask != nil {
				reg.Register(&tool.AskUserTool{Ask: ask})
			}
		case "subagent_run":
			if st.cfg.Runtime.Subagents {
				reg.Register(&subagent.SubagentTool{MaxDepth: st.cfg.Runtime.SubagentMaxDepth})
			}
		case "subagent_parallel":
			if st.cfg.Runtime.Subagents {
				reg.Register(&subagent.ParallelTool{})
			}
		}
	}
}
