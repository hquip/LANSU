package agentcore

import (
	"os/exec"
	"xbai/internal/processtree"
)

func startCommandProcessTree(cmd *exec.Cmd, limits ...int64) (commandProcessTree, error) {
	return processtree.Start(cmd, limits...)
}
