//go:build !windows

package apitest

import "os/exec"

func hideWindow(c *exec.Cmd) {}
