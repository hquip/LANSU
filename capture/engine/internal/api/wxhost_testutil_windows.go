//go:build windows

package api

import (
	"os"
	"path/filepath"
)

// mkdirAll and writeFile keep the wxhost tests free of an os import in each
// case; they exist only for fixture setup.

func mkdirAll(path string) error { return os.MkdirAll(path, 0o755) }

func writeFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}
