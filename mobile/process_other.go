//go:build !windows

package mobile

import "os/exec"

func hideWindow(command *exec.Cmd) {}
