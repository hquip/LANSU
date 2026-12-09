package cliapp

import (
	"fmt"
	"strings"

	"github.com/spf13/cobra"

	"xbai/trust"
)

func (a *App) trustCommand(f *flags) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "trust",
		Short: "Inspect and manage explicit content-addressed trust for project resources",
	}

	statusCmd := &cobra.Command{
		Use:   "status",
		Short: "Show trust status and resource fingerprint for the current project",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			root, store, err := a.trustContext(f)
			if err != nil {
				return err
			}
			res, checkErr := store.Check(root, trust.ScopeAll)
			if f.json {
				payload := map[string]any{
					"status":        res.Status,
					"allowed":       res.Allowed,
					"project_root":  res.ProjectRoot,
					"digest":        res.Fingerprint.Digest,
					"files":         res.Fingerprint.Files,
					"changed_files": res.ChangedFiles,
					"store_path":    store.Path(),
				}
				if res.Entry != nil {
					payload["trusted_scopes"] = res.Entry.Scopes
					payload["trusted_at"] = res.Entry.TrustedAt
				}
				if checkErr != nil {
					payload["error"] = checkErr.Error()
				}
				return a.encodeJSON(payload)
			}
			if checkErr != nil {
				return checkErr
			}
			fmt.Fprintf(a.Out, "project: %s\nstatus: %s\ndigest: %s\nresources: %d\n", res.ProjectRoot, res.Status, res.Fingerprint.Digest, len(res.Fingerprint.Files))
			if res.Entry != nil {
				fmt.Fprintf(a.Out, "scopes: %s\n", joinScopes(res.Entry.Scopes))
			}
			if len(res.ChangedFiles) > 0 {
				fmt.Fprintln(a.Out, "changed:")
				for _, ch := range res.ChangedFiles {
					fmt.Fprintf(a.Out, "  %s\n", ch)
				}
			}
			return nil
		},
	}

	var scopeFlag string
	allowCmd := &cobra.Command{
		Use:   "allow",
		Short: "Approve the current project's hashed config, tools, MCP, hooks, prompts, and skills",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			root, store, err := a.trustContext(f)
			if err != nil {
				return err
			}
			scopes := parseTrustScopes(scopeFlag)
			entry, err := store.Trust(root, scopes...)
			if err != nil {
				return err
			}
			if f.json {
				return a.encodeJSON(map[string]any{
					"status":       trust.StatusTrusted,
					"project_root": entry.ProjectRoot,
					"digest":       entry.Digest,
					"scopes":       entry.Scopes,
					"file_count":   len(entry.Files),
					"trusted_at":   entry.TrustedAt,
					"store_path":   store.Path(),
				})
			}
			fmt.Fprintf(a.Out, "trusted %s\ndigest: %s\nscopes: %s\nfiles: %d\n", entry.ProjectRoot, entry.Digest, joinScopes(entry.Scopes), len(entry.Files))
			return nil
		},
	}
	allowCmd.Flags().StringVar(&scopeFlag, "scope", "all", "comma-separated scopes to approve (all, config, tools, mcp, prompts, hooks, skills)")

	revokeCmd := &cobra.Command{
		Use:   "revoke",
		Short: "Revoke explicit trust for the current project",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			root, store, err := a.trustContext(f)
			if err != nil {
				return err
			}
			removed, err := store.Revoke(root)
			if err != nil {
				return err
			}
			if f.json {
				return a.encodeJSON(map[string]any{
					"project_root": root,
					"revoked":      removed,
					"store_path":   store.Path(),
				})
			}
			if removed {
				fmt.Fprintf(a.Out, "revoked trust for %s\n", root)
			} else {
				fmt.Fprintf(a.Out, "no trust record for %s\n", root)
			}
			return nil
		},
	}

	listCmd := &cobra.Command{
		Use:   "list",
		Short: "List all trusted projects stored in the trust ledger",
		Args:  cobra.NoArgs,
		RunE: func(_ *cobra.Command, _ []string) error {
			_, store, err := a.trustContext(f)
			if err != nil {
				return err
			}
			entries, err := store.List()
			if err != nil {
				return err
			}
			if f.json {
				return a.encodeJSON(map[string]any{
					"store_path": store.Path(),
					"entries":    entries,
				})
			}
			if len(entries) == 0 {
				fmt.Fprintln(a.Out, "no trusted projects")
				return nil
			}
			for _, e := range entries {
				short := e.Digest
				if len(short) > 12 {
					short = short[:12]
				}
				fmt.Fprintf(a.Out, "%s  [%s]  sha256:%s  (%d files)\n", e.ProjectRoot, joinScopes(e.Scopes), short, len(e.Files))
			}
			return nil
		},
	}

	cmd.AddCommand(statusCmd, allowCmd, revokeCmd, listCmd)
	return cmd
}

func (a *App) trustContext(f *flags) (string, *trust.Store, error) {
	cwd, err := a.workspace(f.cwd)
	if err != nil {
		return "", nil, err
	}
	root := findProjectRoot(cwd)
	path, err := trust.DefaultStorePath("")
	if err != nil {
		return "", nil, err
	}
	return root, trust.NewStore(path), nil
}

func parseTrustScopes(raw string) []trust.Scope {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return []trust.Scope{trust.ScopeAll}
	}
	var out []trust.Scope
	for _, part := range strings.Split(raw, ",") {
		part = strings.ToLower(strings.TrimSpace(part))
		if part != "" {
			out = append(out, trust.Scope(part))
		}
	}
	return out
}

func joinScopes(scopes []trust.Scope) string {
	parts := make([]string, len(scopes))
	for i, s := range scopes {
		parts[i] = string(s)
	}
	return strings.Join(parts, ",")
}
