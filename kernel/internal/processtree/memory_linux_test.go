//go:build linux

package processtree

import (
	"context"
	"os/exec"
	"strings"
	"testing"
	"time"
	backgroundprocess "xbai/internal/process"
)

func TestLinuxMemoryWatchStopsTheOwnedProcessGroup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	ctx = backgroundprocess.WithMemoryLimit(ctx, 1)
	cmd := exec.CommandContext(ctx, "sh", "-c", "sleep 10")
	err := Run(ctx, cmd)
	if err == nil || !strings.Contains(err.Error(), "memory limit") {
		t.Fatalf("memory guard did not stop process: %v", err)
	}
}
