//go:build windows

package embedded

import "github.com/spf13/cobra"

func init() {
	// Explorer is the intended launcher of a desktop host, not a CLI misuse.
	// Cobra's Windows preExecHook otherwise sleeps and calls os.Exit(1), which
	// terminates the entire Wails process before RunE or a model call begins.
	// Set once during package initialization, before concurrent Run calls;
	// this affects only binaries importing embedded, not cmd/x-bai's CLI.
	// Do not restore it after a run: another concurrent run may still need it.
	cobra.MousetrapHelpText = ""
}
