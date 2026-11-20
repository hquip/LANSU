//go:build !windows

package cliapp

// consoleKeyReader is unsupported off Windows for now, so startRunKeyWatch falls
// back to a no-op watcher and Ctrl+C (SIGINT) stays the sole run interrupt. A
// termios/poll implementation can be added here later without touching the
// caller or the Windows path.
type consoleKeyReader struct{}

func newConsoleKeyReader(fd uintptr) (*consoleKeyReader, error) {
	return nil, errRunKeyWatchUnsupported
}

func (c *consoleKeyReader) poll(timeoutMs uint32) (bool, error) {
	return false, errRunKeyWatchUnsupported
}

func (c *consoleKeyReader) close() error { return nil }
