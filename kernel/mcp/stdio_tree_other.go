//go:build !windows

package mcp

import "os/exec"

func containMCPProcess(cmd *exec.Cmd) (func(), error) { return func() {}, nil }
