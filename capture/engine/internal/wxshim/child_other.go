//go:build !windows

package wxshim

import "time"

// RunInChild is unavailable off Windows.
func RunInChild(binary, runtimeDir, mode string, timeout time.Duration) (RunResult, error) {
	return RunResult{Binary: binary, Mode: mode}, ErrUnsupported
}
