package main

import "lansu/captureengine/internal/runtimecfg"

func acquireStateDirLock(stateDir, generation string) (func(), error) {
	return runtimecfg.AcquireStateDirLock(stateDir, generation)
}
