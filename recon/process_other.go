//go:build !windows

package recon

import "os/exec"

func hideWindow(cmd *exec.Cmd) {}
