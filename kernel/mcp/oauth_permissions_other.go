//go:build !windows

package mcp

import "os"

func protectOAuthFile(path string) error { return os.Chmod(path, 0600) }
