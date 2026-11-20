//go:build windows

package embedded

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/inconshreveable/mousetrap"
	"github.com/spf13/cobra"
)

func TestEmbeddedDisablesExplorerMousetrap(t *testing.T) {
	if cobra.MousetrapHelpText != "" {
		t.Fatal("embedded host still enables Cobra's Explorer exit hook")
	}
}

// Cobra/mousetrap tests the *parent executable's basename*. Create our own
// parent fixture named explorer.exe in t.TempDir; do not touch the real shell.
// This reproduces the real double-click branch that terminal-run tests miss.
func TestExplorerLaunchedEmbeddedCommandReturnsWithoutExitingHost(t *testing.T) {
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	parentPath := filepath.Join(dir, "explorer.exe")
	in, err := os.Open(self)
	if err != nil {
		t.Fatal(err)
	}
	out, err := os.OpenFile(parentPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0700)
	if err != nil {
		in.Close()
		t.Fatal(err)
	}
	_, copyErr := io.Copy(out, in)
	in.Close()
	closeErr := out.Close()
	if copyErr != nil {
		t.Fatal(copyErr)
	}
	if closeErr != nil {
		t.Fatal(closeErr)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, parentPath, "-test.run=^TestExplorerLaunchHelper$")
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	cmd.Env = append(os.Environ(), "XBAI_EXPLORER_HELPER=parent", "XBAI_EXPLORER_CHILD="+self, "XBAI_MISSING_WORKSPACE="+filepath.Join(dir, "missing-workspace"))
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("Explorer-launched embedded host exited: %v\n%s", err, output)
	}
	if !strings.Contains(string(output), "EXPLORER_DETECTED_HOST_ALIVE") {
		t.Fatalf("helper did not reach post-command code: %s", output)
	}
	if bytes.Contains(output, []byte("You need to open cmd.exe")) {
		t.Fatal("console warning leaked into desktop")
	}
}

func TestExplorerLaunchHelper(t *testing.T) {
	switch os.Getenv("XBAI_EXPLORER_HELPER") {
	case "parent":
		cmd := exec.Command(os.Getenv("XBAI_EXPLORER_CHILD"), "-test.run=^TestExplorerLaunchHelper$")
		cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
		cmd.Env = append(os.Environ(), "XBAI_EXPLORER_HELPER=child")
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			os.Exit(31)
		}
		os.Exit(0)
	case "child":
		if !mousetrap.StartedByExplorer() {
			os.Exit(32)
		}
		var output bytes.Buffer
		// Fails before configuration/model loading, after Cobra's preExecHook.
		// No credential access, model requests, system proxy or UI interaction.
		err := Run(context.Background(), Params{Task: "local regression", Workspace: os.Getenv("XBAI_MISSING_WORKSPACE"), Profile: "review", Approval: "readonly"}, &output, &output)
		if err == nil {
			os.Exit(33)
		}
		fmt.Println("EXPLORER_DETECTED_HOST_ALIVE")
		os.Exit(0)
	default:
		t.Skip("subprocess fixture only")
	}
}
