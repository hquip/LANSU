//go:build !windows

package claudesdk

import "os/exec"

func hideWindow(*exec.Cmd) {}
