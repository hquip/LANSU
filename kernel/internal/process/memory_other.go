//go:build !linux

package backgroundprocess

// Windows enforces the configured limit in its Job Object before resuming.
func WatchMemory(pid int, limit int64, kill func()) *MemoryWatch { return nil }
