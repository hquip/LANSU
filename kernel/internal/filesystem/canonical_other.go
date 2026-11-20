//go:build !windows

package filesystem

import "path/filepath"

// Canonical resolves an existing filesystem path, including symbolic links.
func Canonical(path string) (string, error) { return filepath.EvalSymlinks(path) }
