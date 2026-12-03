//go:build darwin && (!arm64 || !cgo)

package wxhostmac

import "errors"

func runWCDYHost(rt Runtime, exe, launchConfig, appID string, loginBuffer []byte) error {
	return errors.New("macOS WCDY host requires arm64 and CGO_ENABLED=1")
}
