package cliapp

import (
	"fmt"
	"github.com/spf13/cobra"
	"path/filepath"
	"xbai/dispatch"
)

func (a *App) agentsCommand(f *flags) *cobra.Command {
	root := &cobra.Command{Use: "agents", Short: "inspect agent progress and request targeted cancellation"}
	var group string
	root.PersistentFlags().StringVar(&group, "root-session", "", "filter by root session ID")
	registry := func() (*dispatch.Registry, error) {
		st, e := a.loadState(f, false)
		if e != nil {
			return nil, e
		}
		return &dispatch.Registry{Root: filepath.Join(st.dataDir, "agents")}, nil
	}
	root.AddCommand(&cobra.Command{Use: "list", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		r, e := registry()
		if e != nil {
			return e
		}
		rows, e := r.List(group)
		if e != nil {
			return e
		}
		return a.encodeJSON(rows)
	}})
	root.AddCommand(&cobra.Command{Use: "show ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		r, e := registry()
		if e != nil {
			return e
		}
		row, e := r.Get(args[0])
		if e != nil {
			return e
		}
		if group != "" && row.RootID != group {
			return fmt.Errorf("agent is outside selected root session")
		}
		return a.encodeJSON(row)
	}})
	root.AddCommand(&cobra.Command{Use: "cancel ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		r, e := registry()
		if e != nil {
			return e
		}
		row, e := r.Get(args[0])
		if e != nil {
			return e
		}
		if group != "" && row.RootID != group {
			return fmt.Errorf("agent is outside selected root session")
		}
		if e = r.Cancel(args[0]); e != nil {
			return e
		}
		return a.encodeJSON(map[string]any{"id": args[0], "cancel_requested": true})
	}})
	return root
}
