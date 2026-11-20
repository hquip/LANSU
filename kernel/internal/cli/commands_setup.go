package cliapp

import (
	"errors"
	"fmt"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"

	"xbai/audit"
	"xbai/config"
	policy "xbai/permission"
	"xbai/sandbox"
	"xbai/tool/local"
)

func (a *App) doctorCommand(f *flags) *cobra.Command {
	var probe bool
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "check the local agent environment",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := a.loadState(f, true)
			if err != nil {
				return err
			}
			reviewCfg := st.cfg.ReviewLLM()
			mcpCount := 0
			if st.mcp != nil {
				mcpCount = len(st.mcp.List())
			}
			localTools, localToolErr := localtool.LoadManifests(st.root)
			checks := map[string]any{
				"workspace":           st.root,
				"cwd":                 st.cwd,
				"data_dir":            st.dataDir,
				"llm_enabled":         st.cfg.LLM.Enabled,
				"llm_stream":          st.cfg.LLM.Stream,
				"llm_provider":        st.cfg.LLM.Provider,
				"llm_wire_api":        st.cfg.LLM.WireAPI,
				"llm_base_url_set":    strings.TrimSpace(st.cfg.LLM.BaseURL) != "",
				"llm_model_set":       strings.TrimSpace(st.cfg.LLM.Model) != "",
				"review_enabled":      reviewCfg.Enabled,
				"review_provider":     reviewCfg.Provider,
				"review_model_set":    reviewCfg.Enabled && strings.TrimSpace(reviewCfg.Model) != "",
				"review_base_url_set": strings.TrimSpace(reviewCfg.BaseURL) != "",
				"skills":              0,
				"memory_enabled":      st.memory != nil && st.memory.Enabled(),
				"mcp_enabled":         st.cfg.MCP.Enabled,
				"mcp_servers":         mcpCount,
				"local_tools":         len(localTools),
				"local_tools_error":   errorString(localToolErr),
			}
			if st.skills != nil {
				checks["skills"] = len(st.skills.All())
			}
			commands := map[string]bool{}
			for _, name := range []string{"git", "rg", "go", "node", "ollama"} {
				_, lookupErr := osexec.LookPath(name)
				commands[name] = lookupErr == nil
			}
			_, pythonErr := audit.PythonExecutable()
			checks["python_ast_command_found"] = pythonErr == nil
			checks["javascript_typescript_ast"] = "native"
			checks["sandbox_backend"] = st.cfg.Runtime.Sandbox.Backend
			checks["subagent_workspace"] = st.cfg.Runtime.SubagentWorkspace
			checks["model_routing"] = st.cfg.LLM.Routing != nil
			checks["agent_limits"] = map[string]int{"active": st.cfg.Runtime.MaxActiveAgents, "nodes": st.cfg.Runtime.MaxAgentNodes, "models": st.cfg.Runtime.MaxModelConcurrency, "endpoint": st.cfg.Runtime.ModelEndpointConcurrency, "rpm": st.cfg.Runtime.ModelRequestsPerMinute}
			checks["python_ast_probe"] = "not_run"
			checks["sandbox_probe"] = "not_run"
			if probe {
				e := audit.ProbePython(cmd.Context())
				checks["python_ast_probe"] = e == nil
				checks["python_ast_error"] = errorString(e)
				if sandbox.Enabled(st.cfg.Runtime.Sandbox) {
					_, e = sandbox.New(cmd.Context(), st.cfg.Runtime.Sandbox, st.root)
					checks["sandbox_probe"] = e == nil
					checks["sandbox_error"] = errorString(e)
				} else {
					checks["sandbox_probe"] = "disabled"
				}
			}
			checks["commands"] = commands
			if f.json {
				return a.encodeJSON(checks)
			}
			for _, key := range []string{"workspace", "cwd", "data_dir", "llm_enabled", "llm_stream", "llm_provider", "llm_wire_api", "llm_base_url_set", "llm_model_set", "review_enabled", "review_provider", "review_model_set", "review_base_url_set", "skills", "memory_enabled", "mcp_enabled", "mcp_servers", "local_tools", "local_tools_error", "python_ast_command_found", "javascript_typescript_ast", "sandbox_backend", "subagent_workspace", "model_routing", "python_ast_probe", "sandbox_probe"} {
				fmt.Fprintf(a.Out, "%-20s %v\n", key+":", checks[key])
			}
			fmt.Fprintln(a.Out, "commands:")
			for _, name := range []string{"git", "rg", "go", "node", "ollama"} {
				fmt.Fprintf(a.Out, "  %-10s %v\n", name, commands[name])
			}
			return nil
		},
	}
	cmd.Flags().BoolVar(&probe, "probe", false, "verify trusted parser and configured sandbox dependencies; no model request")
	return cmd
}

func (a *App) configCommand(f *flags) *cobra.Command {
	cmd := &cobra.Command{Use: "config", Short: "manage local configuration"}
	initCmd := &cobra.Command{
		Use:   "init [path]",
		Short: "write a starter config without overwriting an existing file",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			home, err := os.UserHomeDir()
			if err != nil {
				return err
			}
			path := filepath.Join(home, ".agent", "config.yaml")
			if len(args) == 1 && strings.TrimSpace(args[0]) != "" {
				cwd, err := a.workspace(f.cwd)
				if err != nil {
					return err
				}
				root := findProjectRoot(cwd)
				path = resolveFrom(root, args[0])
			}
			if err := config.SaveExample(path); err != nil {
				return err
			}
			fmt.Fprintln(a.Out, path)
			return nil
		},
	}
	showCmd := &cobra.Command{
		Use:   "show",
		Short: "show effective configuration with secrets redacted",
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			body, err := yaml.Marshal(st.cfg.Redacted())
			if err != nil {
				return err
			}
			_, err = a.Out.Write(body)
			return err
		},
	}
	cmd.AddCommand(initCmd, showCmd)
	return cmd
}

func (a *App) mcpCommand(f *flags) *cobra.Command {
	root := &cobra.Command{
		Use:   "mcp",
		Short: "inspect and manage runtime MCP servers",
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "list configured MCP servers without connecting",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			rows := st.mcp.List()
			if f.json {
				return a.encodeJSON(rows)
			}
			for _, row := range rows {
				fmt.Fprintf(a.Out, "%s\t%s\tenabled=%v connected=%v tools=%d", row.Name, row.Transport, row.Enabled, row.Connected, row.Tools)
				if row.BearerTokenEnv != "" {
					fmt.Fprintf(a.Out, " auth_env=%s", row.BearerTokenEnv)
				}
				fmt.Fprintln(a.Out)
			}
			return nil
		},
	}

	var transport, endpoint, bearerTokenEnv string
	var enabled, active bool
	var env, allow, deny, effects []string
	addCmd := &cobra.Command{
		Use:   "add NAME [COMMAND] [ARGS...]",
		Short: "add or replace a runtime MCP server (put -- before command args that start with -)",
		Args:  cobra.MinimumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			server := config.MCPServerConfig{
				Name: args[0], Enabled: enabled, Active: active,
				Transport: strings.ToLower(strings.TrimSpace(transport)), URL: strings.TrimSpace(endpoint),
				BearerTokenEnv: strings.TrimSpace(bearerTokenEnv),
				Env:            append([]string(nil), env...), ToolAllow: append([]string(nil), allow...),
				ToolDeny: append([]string(nil), deny...), Effects: append([]string(nil), effects...),
			}
			switch server.Transport {
			case "":
				server.Transport = "stdio"
			case "http", "streamable-http":
				server.Transport = "streamable_http"
			}
			if len(effects) == 0 {
				server.Effects = []string{"unknown"}
			}
			if server.Transport == "stdio" {
				if len(args) < 2 {
					return errors.New("stdio MCP server requires COMMAND")
				}
				server.Command = args[1]
				server.Args = append([]string(nil), args[2:]...)
			} else if server.Transport == "sse" || server.Transport == "streamable_http" {
				if server.URL == "" {
					return fmt.Errorf("%s MCP server requires --url", server.Transport)
				}
				if len(args) > 1 {
					return fmt.Errorf("%s MCP server does not accept COMMAND arguments", server.Transport)
				}
				if len(server.Env) > 0 {
					return fmt.Errorf("%s MCP server does not accept --env; use --bearer-token-env for bearer authentication", server.Transport)
				}
			} else {
				return fmt.Errorf("unsupported MCP transport %q", server.Transport)
			}
			if err := st.mcp.Upsert(server); err != nil {
				return err
			}
			if f.json {
				return a.encodeJSON(map[string]any{"saved": true, "name": server.Name, "enabled": server.Enabled})
			}
			fmt.Fprintf(a.Out, "saved MCP server %s (enabled=%v); use --mcp on a run to expose it\n", server.Name, server.Enabled)
			return nil
		},
	}
	addCmd.Flags().StringVar(&transport, "transport", "stdio", "transport: stdio, sse, or streamable_http")
	addCmd.Flags().StringVar(&endpoint, "url", "", "HTTP endpoint URL for sse or streamable_http")
	addCmd.Flags().StringVar(&bearerTokenEnv, "bearer-token-env", "", "environment variable containing the HTTP bearer token")
	addCmd.Flags().BoolVar(&enabled, "enabled", false, "enable this server for MCP runs")
	addCmd.Flags().BoolVar(&active, "active", false, "mark exposed tools as requiring --active")
	addCmd.Flags().StringSliceVar(&env, "env", nil, "explicit child environment entry KEY=VALUE (repeatable)")
	addCmd.Flags().StringSliceVar(&allow, "tool-allow", nil, "allowed raw MCP tool name (repeatable)")
	addCmd.Flags().StringSliceVar(&deny, "tool-deny", nil, "denied raw MCP tool name (repeatable)")
	addCmd.Flags().StringSliceVar(&effects, "effects", nil, "declared effects: read,write,exec,network,git_remote,destructive,unknown")

	makeEnabledCmd := func(name string, value bool) *cobra.Command {
		return &cobra.Command{
			Use:   name + " NAME",
			Short: name + " a runtime MCP server",
			Args:  cobra.ExactArgs(1),
			RunE: func(cmd *cobra.Command, args []string) error {
				st, err := a.loadState(f, false)
				if err != nil {
					return err
				}
				if err := st.mcp.SetEnabled(args[0], value); err != nil {
					return err
				}
				if f.json {
					return a.encodeJSON(map[string]any{"name": args[0], "enabled": value})
				}
				fmt.Fprintf(a.Out, "%s %s\n", args[0], map[bool]string{true: "enabled", false: "disabled"}[value])
				return nil
			},
		}
	}

	testCmd := &cobra.Command{
		Use:   "test NAME",
		Short: "connect to one MCP server and list its tools",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			st, err := a.loadState(f, false)
			if err != nil {
				return err
			}
			mode, err := policy.ParseMode(st.cfg.Runtime.Approval)
			if err != nil {
				return err
			}
			approver := policy.NewTerminalApprover(mode, a.In, a.Err)
			tools, err := st.mcp.RestartApproved(cmd.Context(), args[0], approver)
			defer st.mcp.Close()
			if err != nil {
				return err
			}
			if f.json {
				return a.encodeJSON(map[string]any{"name": args[0], "tools": tools})
			}
			for _, tool := range tools {
				fmt.Fprintf(a.Out, "%s\t%s\n", tool.Name, tool.Description)
			}
			return nil
		},
	}

	root.AddCommand(listCmd, addCmd, makeEnabledCmd("enable", true), makeEnabledCmd("disable", false), testCmd, a.mcpAuthCommand(f))
	return root
}
