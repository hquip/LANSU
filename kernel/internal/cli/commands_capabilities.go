package cliapp

import (
	"bufio"
	"encoding/json"
	"fmt"
	"github.com/spf13/cobra"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
	"xbai/audit"
	"xbai/mcp"
	"xbai/transcript"
	"xbai/workspaces"
)

func (a *App) auditCommand(f *flags) *cobra.Command {
	var path, input, output, sarif string
	var lexical bool
	cmd := &cobra.Command{Use: "audit", Short: "statically audit source or normalize a local SARIF report", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		st, e := a.loadState(f, false)
		if e != nil {
			return e
		}
		root := st.root
		if path != "" {
			root, e = filepath.Abs(path)
			if e != nil {
				return e
			}
		}
		var report audit.Report
		if input != "" {
			file, err := os.Open(input)
			if err != nil {
				return err
			}
			b, err := io.ReadAll(io.LimitReader(file, (8<<20)+1))
			file.Close()
			if err != nil {
				return err
			}
			report, e = audit.ImportSARIF(root, b)
		} else {
			report, e = audit.ScanWithOptions(cmd.Context(), root, audit.ScanOptions{Lexical: lexical})
		}
		if e != nil {
			return e
		}
		if sarif != "" {
			b, err := audit.ExportSARIF(report)
			if err != nil {
				return err
			}
			if err = os.WriteFile(sarif, b, 0600); err != nil {
				return err
			}
		}
		if output != "" {
			file, err := os.OpenFile(output, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
			if err != nil {
				return err
			}
			defer file.Close()
			return json.NewEncoder(file).Encode(report)
		}
		return a.encodeJSON(report)
	}}
	cmd.Flags().StringVar(&path, "path", "", "source directory (defaults to workspace)")
	cmd.Flags().StringVar(&input, "import-sarif", "", "local SARIF 2.1.0 report")
	cmd.Flags().StringVar(&output, "output", "", "write JSON findings to a file")
	cmd.Flags().StringVar(&sarif, "sarif-out", "", "write SARIF findings")
	cmd.Flags().BoolVar(&lexical, "lexical", false, "explicitly use the legacy lexical front end")
	return cmd
}
func (a *App) storageCommand(f *flags) *cobra.Command {
	root := &cobra.Command{Use: "storage", Short: "preview or apply private transcript maintenance"}
	var directory string
	root.PersistentFlags().StringVar(&directory, "store", "", "transcript store (defaults to runtime transcripts)")
	store := func() (*transcript.Store, error) {
		if directory != "" {
			return transcript.NewStore(directory), nil
		}
		st, e := a.loadState(f, false)
		if e != nil {
			return nil, e
		}
		return transcript.NewStore(filepath.Join(st.dataDir, "transcripts")), nil
	}
	var id, parent string
	var applyRepair bool
	repair := &cobra.Command{Use: "repair", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		s, e := store()
		if e != nil {
			return e
		}
		r, e := s.RepairTail(id, parent, applyRepair)
		if e != nil {
			return e
		}
		return a.encodeJSON(r)
	}}
	repair.Flags().StringVar(&id, "session", "", "session ID")
	repair.Flags().StringVar(&parent, "parent", "", "expected parent ID")
	repair.Flags().BoolVar(&applyRepair, "apply", false, "apply repair after making a backup")
	var archiveID string
	archive := &cobra.Command{Use: "archive", Short: "move an inactive transcript into a private archive", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		s, e := store()
		if e != nil {
			return e
		}
		path, e := s.Archive(archiveID)
		if e != nil {
			return e
		}
		return a.encodeJSON(map[string]string{"archive": path})
	}}
	archive.Flags().StringVar(&archiveID, "session", "", "session ID to archive")
	var days int
	var quota int64
	var keep []string
	var applyPrune bool
	prune := &cobra.Command{Use: "prune", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		if days < 0 || days > 36500 || quota < 0 || quota > 1<<40 || days == 0 && quota == 0 {
			return fmt.Errorf("specify valid ttl-days or max-mb")
		}
		s, e := store()
		if e != nil {
			return e
		}
		r, e := s.Prune(transcript.RetentionPolicy{TTL: time.Duration(days) * 24 * time.Hour, MaxBytes: quota << 20, KeepIDs: keep}, applyPrune)
		if e != nil {
			return e
		}
		return a.encodeJSON(r)
	}}
	prune.Flags().IntVar(&days, "ttl-days", 0, "retention age")
	prune.Flags().Int64Var(&quota, "max-mb", 0, "transcript quota")
	prune.Flags().StringSliceVar(&keep, "keep", nil, "protected session IDs")
	prune.Flags().BoolVar(&applyPrune, "apply", false, "delete the previewed eligible logs")
	root.AddCommand(repair, archive, prune)
	return root
}
func (a *App) workspacesCommand(f *flags) *cobra.Command {
	root := &cobra.Command{Use: "workspaces", Short: "inspect, merge or roll back isolated child source changes"}
	store := func() (*workspaces.Store, error) {
		st, e := a.loadState(f, false)
		if e != nil {
			return nil, e
		}
		return &workspaces.Store{Root: filepath.Join(st.dataDir, "workspaces")}, nil
	}
	root.AddCommand(&cobra.Command{Use: "list", Args: cobra.NoArgs, RunE: func(cmd *cobra.Command, args []string) error {
		s, e := store()
		if e != nil {
			return e
		}
		rows, e := s.List()
		if e != nil {
			return e
		}
		return a.encodeJSON(rows)
	}})
	for _, action := range []string{"diff", "merge", "rollback"} {
		root.AddCommand(&cobra.Command{Use: action + " ID", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			s, e := store()
			if e != nil {
				return e
			}
			if action == "rollback" {
				if e = s.Rollback(cmd.Context(), args[0]); e != nil {
					return e
				}
				return a.encodeJSON(map[string]any{"workspace": args[0], "state": "rolled_back"})
			}
			var d workspaces.Diff
			if action == "merge" {
				d, e = s.Merge(cmd.Context(), args[0])
			} else {
				d, e = s.Diff(cmd.Context(), args[0])
			}
			if e != nil {
				return e
			}
			return a.encodeJSON(d)
		}})
	}
	return root
}
func (a *App) mcpAuthCommand(f *flags) *cobra.Command {
	root := &cobra.Command{Use: "auth", Short: "manage resource-bound MCP OAuth login"}
	for _, action := range []string{"start", "finish", "status", "logout"} {
		root.AddCommand(&cobra.Command{Use: action + " SERVER", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
			st, e := a.loadState(f, false)
			if e != nil {
				return e
			}
			server, ok := st.mcp.Definition(args[0])
			if !ok || server.OAuth == nil {
				return fmt.Errorf("server must configure oauth")
			}
			o := server.OAuth
			pending := o.TokenFile + ".pending"
			switch action {
			case "start":
				flow, err := mcp.BeginOAuth(cmd.Context(), mcp.OAuthConfig{Resource: server.URL, ClientID: o.ClientID, RedirectURL: o.RedirectURL, Issuer: o.Issuer, MetadataURL: o.MetadataURL, Scopes: o.Scopes}, nil)
				if err != nil {
					return err
				}
				if err = mcp.SaveOAuthFile(pending, flow); err != nil {
					return err
				}
				return a.encodeJSON(map[string]any{"authorization_url": flow.AuthorizationURL, "next": "finish"})
			case "finish":
				var flow mcp.OAuthFlow
				if e = mcp.LoadOAuthFile(pending, &flow); e != nil {
					return e
				}
				if flow.Config.Resource != server.URL || flow.Config.ClientID != o.ClientID || flow.Config.RedirectURL != o.RedirectURL {
					return fmt.Errorf("pending login configuration changed")
				}
				if a.In == nil {
					return fmt.Errorf("callback input is unavailable")
				}
				fmt.Fprintln(a.Err, "Paste the complete callback URL:")
				reader := bufio.NewReader(io.LimitReader(a.In, 64<<10))
				callback, e := reader.ReadString('\n')
				if e != nil && e != io.EOF {
					return e
				}
				token, e := mcp.FinishOAuth(cmd.Context(), flow, strings.TrimSpace(callback), nil)
				if e != nil {
					return e
				}
				if e = mcp.SaveOAuthFile(o.TokenFile, token); e != nil {
					return e
				}
				if e = os.Remove(pending); e != nil {
					return e
				}
				return a.encodeJSON(map[string]any{"logged_in": true})
			case "status":
				var token mcp.OAuthToken
				if e = mcp.LoadOAuthFile(o.TokenFile, &token); e != nil {
					return e
				}
				return a.encodeJSON(map[string]any{"resource_matches": token.Resource == server.URL, "client_matches": token.ClientID == o.ClientID, "expired": time.Now().After(token.Expiry), "refresh_available": token.RefreshToken != ""})
			case "logout":
				for _, p := range []string{o.TokenFile, pending} {
					if e = os.Remove(p); e != nil && !os.IsNotExist(e) {
						return e
					}
				}
				return a.encodeJSON(map[string]any{"logged_out": true})
			}
			return nil
		}})
	}
	return root
}
