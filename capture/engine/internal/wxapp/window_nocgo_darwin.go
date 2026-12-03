//go:build darwin && (!arm64 || !cgo)

package wxapp

const nativeWindowsAvailable = false

func setHidden(int, bool) bool { return false }
