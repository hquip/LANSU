//go:build !windows

package audit

import (
	"context"
	"os/exec"
)

func pythonCommand(ctx context.Context, exe, script string) (*exec.Cmd, error) {
	return exec.CommandContext(ctx, exe, "-I", "-S", "-X", "utf8", "-c", script), nil
}
