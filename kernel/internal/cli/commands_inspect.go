package cliapp

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"xbai/config"
	agentloop "xbai/harness"
	policy "xbai/permission"
)

func (a *App) providersCommand(f *flags) *cobra.Command {
	var supportedOnly bool
	var availableOnly bool
	cmd := &cobra.Command{
		Use:   "providers",
		Short: "list built-in model providers and their transport support",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			availability := config.RunnableProviderCatalog(os.LookupEnv)
			rows := make([]config.ProviderDefinition, 0, len(availability))
			availRows := make([]config.ProviderAvailability, 0, len(availability))
			for _, item := range availability {
				definition := item.Definition
				if supportedOnly && !config.IsTransportSupported(definition.Support) {
					continue
				}
				if availableOnly && !item.Runnable {
					continue
				}
				rows = append(rows, definition)
				availRows = append(availRows, item)
			}
			sort.Slice(rows, func(i, j int) bool { return rows[i].ID < rows[j].ID })
			if f.json {
				return a.encodeJSON(map[string]any{
					"product":          ProductName,
					"pi_builtin_count": config.PiProviderCount(),
					"count":            len(rows),
					"providers":        rows,
					"availability":     availRows,
				})
			}
			fmt.Fprintf(a.Out, "x-bai providers (%d Pi built-ins + Ollama)\n", config.PiProviderCount())
			for _, item := range availRows {
				definition := item.Definition
				env := strings.Join(definition.APIKeyEnv, ",")
				endpoint := definition.DefaultBaseURL
				if endpoint == "" {
					endpoint = "custom/credential required"
				}
				status := "unavailable"
				if item.Runnable {
					status = "ready"
				}
				fmt.Fprintf(a.Out, "%-28s %-24s %-18s %-11s %-20s %s\n", definition.ID, definition.Name, definition.Support, status, endpoint, env)
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&supportedOnly, "supported-only", false, "hide providers requiring OAuth or cloud credential integration")
	cmd.Flags().BoolVar(&availableOnly, "available", false, "show only providers with both supported transport and active credentials")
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
