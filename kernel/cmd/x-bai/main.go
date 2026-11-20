package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"

	"xbai/internal/cli"
)

func main() {
	// SIGINT is deliberately left to the command layer. Interactive chat owns
	// it while a model/tool run is in flight so Ctrl+C cancels only that run;
	// outside chat the platform's normal SIGINT handling still terminates the
	// process. SIGTERM remains a process-wide cancellation signal.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM)
	defer stop()
	cmd := cliapp.NewCommand(os.Stdin, os.Stdout, os.Stderr)
	cmd.SetContext(ctx)
	if err := cmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "x-bai:", err)
		os.Exit(1)
	}
}
