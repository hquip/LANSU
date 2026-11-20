// Package process exposes the host's process-tree lifecycle to application adapters.
package process

import (
	"os/exec"
	"xbai/internal/processtree"
)

type Handle = processtree.Handle

func Start(cmd *exec.Cmd, memoryBytes int64) (Handle, error) {
	return processtree.Start(cmd, memoryBytes)
}
