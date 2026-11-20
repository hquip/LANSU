package config

import (
	"os"
	"path/filepath"
	"strings"
)

// RelocateRuntimePath recovers managed runtime files after moving an installation.
// Existing explicit paths win; a missing path is changed only when its runtime
// suffix names an existing file inside this installation's data directory.
func RelocateRuntimePath(dataDir, original string) string {
	if !filepath.IsAbs(original) {
		return original
	}
	if _, err := os.Stat(original); err == nil || !os.IsNotExist(err) {
		return original
	}
	normalized := strings.ReplaceAll(original, `\`, "/")
	marker := "/runtime/"
	index := strings.LastIndex(strings.ToLower(normalized), marker)
	if index < 0 {
		return original
	}
	root, err := filepath.Abs(filepath.Join(dataDir, "runtime"))
	if err != nil {
		return original
	}
	candidate := filepath.Join(root, filepath.FromSlash(normalized[index+len(marker):]))
	rel, err := filepath.Rel(root, candidate)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return original
	}
	if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() {
		return candidate
	}
	return original
}
