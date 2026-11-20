//go:build !windows

package hook

import "os/exec"

func hideDriverWindow(cmd *exec.Cmd) {}

func ownDriverProcess(cmd *exec.Cmd) (func(), error) { return func() {}, nil }
