//go:build darwin

package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"runtime"
	"time"

	"lansu/captureengine/internal/wxhostmac"
)

func init() { runtime.LockOSThread() }

func run(runtimeDir, mode, config, arg3, arg4, thisObj, appID, entryPath string, login bool, remote bool, slots string, thenLaunch bool, seedMojo bool, ownSequence bool, asJSON bool, pipeName string, ownPipe bool, parentSeconds int, replyHex string, echo bool, hostPID uint32, productID int, loginUin, loginUser, rootDir string) error {
	var chosen wxhostmac.Runtime
	if runtimeDir != "" {
		chosen, _ = wxhostmac.Resolve(runtimeDir)
	} else if found := wxhostmac.Discover(); len(found) > 0 {
		chosen = found[0]
	}
	if chosen.AppPath == "" {
		return errors.New("未发现 macOS 微信运行时，请设置 CAPX_WMPF_MAC_APP")
	}
	switch mode {
	case wxhostmac.HostWorkerMode:
		return wxhostmac.RunHostWorker(chosen, config, appID)
	case wxhostmac.EmbedderWorkerMode:
		return wxhostmac.WriteEmbedderWorker(chosen)
	case "embed":
		obs, err := wxhostmac.StartEmbedder(context.Background(), chosen, 5*time.Second)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(obs)
	case "dump", "status":
		surface, err := wxhostmac.Inspect(chosen)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(surface)
	default:
		return errors.New("macOS 宿主请通过 LANSU 控制台启动；诊断模式为 dump、status 或 embed")
	}
}
