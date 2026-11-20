package cliapp

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindProjectRootDoesNotPromoteWorkspaceToUserHome(t *testing.T) {
	for _, marker := range []string{".agent", ".git", "go.mod", "package.json", "Cargo.toml"} {
		t.Run(marker, func(t *testing.T) {
			home := t.TempDir()
			workspace := filepath.Join(home, "AppData", "Roaming", "relay-desktop", "workspace")
			if err := os.MkdirAll(workspace, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(home, marker), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if got := findProjectRootWithHome(workspace, home); got != workspace {
				t.Fatalf("workspace was broadened into user home: got %q want %q", got, workspace)
			}
			if got := findProjectRootWithHome(home, home); got != home {
				t.Fatalf("explicitly selected home changed: %q", got)
			}
		})
	}
}

func TestFindProjectRootKeepsProjectMarkersBelowHome(t *testing.T) {
	for _, marker := range []string{".agent", ".git", "go.mod", "package.json", "Cargo.toml"} {
		t.Run(marker, func(t *testing.T) {
			home := t.TempDir()
			root := filepath.Join(home, "projects", "repo")
			workspace := filepath.Join(root, "src", "nested")
			if err := os.MkdirAll(workspace, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(root, marker), nil, 0o600); err != nil {
				t.Fatal(err)
			}
			if got := findProjectRootWithHome(workspace, home); got != root {
				t.Fatalf("project root lost: got %q want %q", got, root)
			}
		})
	}
}

func TestLoadStateKeepsRelayWorkspaceSeparateFromUserConfiguration(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	t.Setenv("AGENT_RUNTIME_DATA_DIR", ".agent/data")
	workspace := filepath.Join(home, "AppData", "Roaming", "relay-desktop", "workspace")
	if err := os.MkdirAll(workspace, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".agent"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, ".agent", "config.yaml"), []byte("llm:\n  enabled: false\n  model: home-settings-test\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	app := &App{}
	st, err := app.loadState(&flags{cwd: workspace, noSkills: true}, false)
	if err != nil {
		t.Fatal(err)
	}
	defer st.mcp.Close()
	if st.root != workspace || st.cwd != workspace {
		t.Fatalf("workspace broadened: cwd=%q root=%q want=%q", st.cwd, st.root, workspace)
	}
	if st.cfg.LLM.Model != "home-settings-test" {
		t.Fatalf("user configuration stopped loading: %q", st.cfg.LLM.Model)
	}
	if !strings.HasPrefix(st.dataDir, workspace+string(filepath.Separator)) {
		t.Fatalf("task data escaped selected workspace: %q", st.dataDir)
	}
}

func TestCaptureRunBaselineSkipsDisabledAndResumedReview(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	for _, tc := range []struct {
		name    string
		enabled bool
		resume  string
	}{{"disabled", false, ""}, {"resumed", true, "session-existing"}} {
		t.Run(tc.name, func(t *testing.T) {
			snapshot, err := captureRunBaseline(context.Background(), missing, tc.enabled, tc.resume)
			if err != nil || snapshot != nil {
				t.Fatalf("unnecessary source-tree scan: snapshot=%v err=%v", snapshot, err)
			}
		})
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := captureRunBaseline(ctx, missing, true, ""); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation lost while preparing review: %v", err)
	}
}
