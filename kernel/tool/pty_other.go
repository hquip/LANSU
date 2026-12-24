//go:build !linux

package tool

import (
	"os"
	"os/exec"
)

func attachInteractivePTY(_ *exec.Cmd) (*os.File, func(), bool) {
	return nil, nil, false
}
