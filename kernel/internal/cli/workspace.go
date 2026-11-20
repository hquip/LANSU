package cliapp

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"xbai/config"
)

func (a *App) promptFromArgs(args []string) (string, error) {
	if text := strings.TrimSpace(strings.Join(args, " ")); text != "" {
		return text, nil
	}
	b, err := io.ReadAll(a.In)
	if err != nil {
		return "", err
	}
	if text := strings.TrimSpace(string(b)); text != "" {
		return text, nil
	}
	return "", errors.New("prompt is required")
}

func (a *App) workspace(raw string) (string, error) {
	if strings.TrimSpace(raw) == "" {
		raw, _ = os.Getwd()
	}
	abs, err := filepath.Abs(raw)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return "", err
	}
	if !info.IsDir() {
		return "", fmt.Errorf("cwd is not a directory: %s", abs)
	}
	return filepath.Clean(abs), nil
}

func findProjectRoot(start string) string {
	home, _ := os.UserHomeDir()
	return findProjectRootWithHome(start, home)
}

func findProjectRootWithHome(start, home string) string {
	start = filepath.Clean(start)
	current := start
	if home != "" {
		home = filepath.Clean(home)
	}
	for {
		// ~/.agent contains user-wide settings, not a project marker. Never
		// promote a workspace under the user profile to the entire home tree
		// (or an ancestor). Explicitly choosing home itself remains supported.
		if home != "" && sameProjectPath(current, home) && !sameProjectPath(current, start) {
			return start
		}
		for _, marker := range []string{".git", ".agent", "go.mod", "package.json", "Cargo.toml"} {
			if _, err := os.Stat(filepath.Join(current, marker)); err == nil {
				return current
			}
		}
		parent := filepath.Dir(current)
		if parent == current {
			return start
		}
		current = parent
	}
}

func sameProjectPath(a, b string) bool {
	if runtime.GOOS == "windows" {
		return strings.EqualFold(a, b)
	}
	return a == b
}

func skillRoots(cfg *config.Config, root string) []string {
	if cfg == nil {
		return nil
	}
	configured := append([]string(nil), cfg.Skills.Dirs...)
	if len(configured) == 0 {
		configured = []string{filepath.Join(root, ".agent", "skills"), filepath.Join(root, "skills")}
		if executable, err := os.Executable(); err == nil {
			configured = append(configured, filepath.Join(filepath.Dir(executable), "skills"))
		}
		if home, err := os.UserHomeDir(); err == nil {
			configured = append(configured, filepath.Join(home, ".agent", "skills"))
		}
	}
	for i := range configured {
		configured[i] = resolveFrom(root, configured[i])
	}
	return configured
}

func resolveFrom(root, path string) string {
	path = strings.TrimSpace(path)
	if path == "" {
		return root
	}
	if path == "~" {
		if home, err := os.UserHomeDir(); err == nil {
			return home
		}
	}
	if strings.HasPrefix(path, "~/") || strings.HasPrefix(path, `~\`) {
		if home, err := os.UserHomeDir(); err == nil {
			path = filepath.Join(home, path[2:])
		}
	}
	if !filepath.IsAbs(path) {
		path = filepath.Join(root, path)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return filepath.Clean(path)
	}
	return filepath.Clean(abs)
}
