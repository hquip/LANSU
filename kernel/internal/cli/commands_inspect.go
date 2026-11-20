package cliapp

import (
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"xbai/config"
	agentloop "xbai/harness"
	policy "xbai/permission"
)

func (a *App) providersCommand(f *flags) *cobra.Command {
	var supportedOnly bool
	cmd := &cobra.Command{
		Use:   "providers",
		Short: "list built-in model providers and their transport support",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			definitions := config.ProviderDefinitions()
			rows := make([]config.ProviderDefinition, 0, len(definitions))
			for _, definition := range definitions {
				if supportedOnly && definition.Support != config.ProviderNative && definition.Support != config.ProviderOpenAICompat && definition.Support != config.ProviderAnthropic {
					continue
				}
				rows = append(rows, definition)
			}
			sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
			if f.json {
				return a.encodeJSON(map[string]any{
					"product": ProductName, "pi_builtin_count": config.PiProviderCount(), "count": len(rows), "providers": rows,
				})
			}
			fmt.Fprintf(a.Out, "x-bai providers (%d Pi built-ins + Ollama)\n", config.PiProviderCount())
			for _, definition := range rows {
				env := strings.Join(definition.APIKeyEnv, ",")
				endpoint := definition.DefaultBaseURL
				if endpoint == "" {
					endpoint = "custom/credential required"
				}
				fmt.Fprintf(a.Out, "%-28s %-24s %-18s %-20s %s\n", definition.ID, definition.Name, definition.Support, endpoint, env)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&supportedOnly, "supported-only", false, "hide providers requiring OAuth or cloud credential integration")
	return cmd
}

func (a *App) toolsCommand(f *flags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "tools",
		Short: "list tools exposed by the selected profile",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			mode, err := policy.ParseMode(st.cfg.Runtime.Approval)
			if err != nil {
				return err
			}
			approver := policy.NewTerminalApprover(mode, a.In, a.Err)
			reg, err := a.buildRegistry(cmd.Context(), st, f, approver)
			if err != nil {
				return err
			}
			if st.mcp != nil {
				defer st.mcp.Close()
			}
			if f.json {
				rows := make([]map[string]any, 0, reg.Len())
				for _, name := range reg.Names() {
					tool, _ := reg.Get(name)
					effects := agentloop.ToolEffects(tool, "{}")
					rows = append(rows, map[string]any{"name": name, "effects": effects, "risk": agentloop.ToolRisk(tool, "{}", effects), "description": tool.Spec().Description})
				}
				return a.encodeJSON(rows)
			}
			for _, name := range reg.Names() {
				tool, _ := reg.Get(name)
				effects := agentloop.ToolEffects(tool, "{}")
				fmt.Fprintf(a.Out, "%-38s %-24s %s\n", name, effects.String(), tool.Spec().Description)
			}
			return nil
		},
	}
	return cmd
}
