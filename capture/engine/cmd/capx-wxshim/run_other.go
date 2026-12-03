//go:build !windows && !darwin

package main

import "errors"

// run is unavailable off Windows: the shim is a PE image only the Windows loader
// can map.
func run(runtimeDir, mode, config, arg3, arg4, thisObj, appID, entryPath string, login bool, remote bool, slots string, thenLaunch bool, seedMojo bool, ownSequence bool, asJSON bool, pipeName string, ownPipe bool, parentSeconds int, replyHex string, echo bool, hostPID uint32, productID int, loginUin, loginUser, rootDir string) error {
	return errors.New("WMPF 宿主 shim 只能在 Windows 上加载")
}
